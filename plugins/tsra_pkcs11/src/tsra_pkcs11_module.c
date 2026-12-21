// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/*
 * Module-global state, the general-purpose functions (C_Initialize / C_Finalize
 * / C_GetInfo), and small shared helpers.
 */

#include "tsra_pkcs11_hsm.h"
#include "tsra_pkcs11_internal.h"
#include "tsra_pkcs11_key.h"
#include "tsra_pkcs11_store_io.h"

#include <stdarg.h>
#include <stdatomic.h>

tsra_pkcs11_module_t g_tsra_pkcs11 = {
    .initialized = false,
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .next_session_handle = 1, /* 0 is CK_INVALID_HANDLE; handles are never reused */
};

void tsra_pkcs11_lock(void)
{
    pthread_mutex_lock(&g_tsra_pkcs11.lock);
}

void tsra_pkcs11_unlock(void)
{
    pthread_mutex_unlock(&g_tsra_pkcs11.lock);
}

CK_RV tsra_pkcs11_lock_initialized(void)
{
    tsra_pkcs11_lock();
    if (!g_tsra_pkcs11.initialized)
    {
        tsra_pkcs11_unlock();
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    return CKR_OK;
}

/*
 * The configuration's debug setting, applied by C_Initialize. Atomic: a log
 * call reads it without the lock, also outside every entry point's lock span.
 */
static _Atomic bool log_enabled = false;

void tsra_pkcs11_log(const char *fmt, ...)
{
    if (!log_enabled)
    {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "[tsra-pkcs11] ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
}

void tsra_pkcs11_pad_str(CK_UTF8CHAR *dst, size_t dstlen, const char *src)
{
    size_t n = src ? strlen(src) : 0;
    if (n > dstlen)
    {
        n = dstlen;
    }
    if (n > 0)
    {
        memcpy(dst, src, n); /* skip when n == 0: memcpy(_, NULL, 0) with src == NULL is UB */
    }
    memset(dst + n, ' ', dstlen - n); /* PKCS#11 fixed-width fields are space-padded */
}

tsra_pkcs11_session_t *tsra_pkcs11_session_lookup(CK_SESSION_HANDLE h)
{
    if (h == CK_INVALID_HANDLE)
    {
        return NULL;
    }
    for (size_t i = 0; i < TSRA_PKCS11_MAX_SESSIONS; i++)
    {
        if (g_tsra_pkcs11.sessions[i].in_use && g_tsra_pkcs11.sessions[i].handle == h)
        {
            return &g_tsra_pkcs11.sessions[i];
        }
    }
    return NULL;
}

/* The device's only AES-GCM key size. */
#define P11_STORE_KEY_BITS 256

/* Every record key encrypts one record only, so a fixed IV never repeats under a key. */
static const CK_BYTE P11_STORE_IV[AES_GCM_IV_LEN] = { 0 };

/* One device AES-GCM call takes at most 16 KiB of AAD and data together, the
 * AAD padded to 32-byte blocks: at most 16 bytes more, then rounded up. */
#define P11_STORE_GCM_MAX (16 * 1024)
#define P11_STORE_GCM_AAD_BLOCK 32
#define P11_STORE_GCM_AAD_PAD (P11_STORE_GCM_AAD_BLOCK / 2)

/* The device session of `slot`'s login, which every record key call runs in. */
static uint32_t store_session(CK_SLOT_ID slot)
{
    return (slot < TSRA_PKCS11_MAX_SLOTS) ? g_tsra_pkcs11.slots[slot].hsm_session : 0;
}

static CK_RV store_key_generate(CK_SLOT_ID slot, CK_BYTE **blob, CK_ULONG *blob_len)
{
    uint32_t session = store_session(slot);
    if (session == 0)
    {
        return CKR_USER_NOT_LOGGED_IN;
    }
    return tsra_pkcs11_key_aes_generate(
        session,
        TSRA_PKCS11_KIND_AES_GCM,
        P11_STORE_KEY_BITS,
        TSRA_PKCS11_SCOPE_PARTITION,
        blob,
        blob_len
    );
}

static CK_RV store_gcm(
    CK_SLOT_ID slot,
    bool encrypt,
    const CK_BYTE *key,
    CK_ULONG key_len,
    const CK_BYTE *aad,
    CK_ULONG aad_len,
    CK_BYTE *data,
    CK_ULONG data_len,
    CK_BYTE *tag
)
{
    uint32_t session = store_session(slot);
    if (session == 0)
    {
        return CKR_USER_NOT_LOGGED_IN;
    }
    CK_ULONG padded_aad = (aad_len + P11_STORE_GCM_AAD_PAD + P11_STORE_GCM_AAD_BLOCK - 1) /
                          P11_STORE_GCM_AAD_BLOCK * P11_STORE_GCM_AAD_BLOCK;
    if ((padded_aad > P11_STORE_GCM_MAX) || (data_len > P11_STORE_GCM_MAX - padded_aad))
    {
        return CKR_DEVICE_MEMORY; /* as a record over the file store's limit */
    }
    uint32_t hkey = 0;
    CK_RV rv = tsra_pkcs11_key_aes_unmask(session, TSRA_PKCS11_KIND_AES_GCM, key, key_len, &hkey);
    if (rv == CKR_OK)
    {
        CK_ULONG out_len = data_len;
        rv = tsra_pkcs11_key_aes_gcm(
            encrypt,
            hkey,
            P11_STORE_IV,
            aad,
            aad_len,
            data,
            data_len,
            tag,
            data,
            &out_len
        );
        tsra_pkcs11_key_release(hkey);
    }
    return rv;
}

static const tsra_pkcs11_store_cipher STORE_CIPHER = {
    .key_generate = store_key_generate,
    .gcm = store_gcm,
};

/*
 * Fork handling. A forked child inherits the module's state: the SDK's
 * partition handles, device sessions and the device keys of active
 * operations, which share the parent's connection to the device, and the
 * session table and object store that refer to them. Releasing any of them in
 * the child would close or delete the parent's on the device, so the child
 * makes no SDK call for them. The child handler only marks the module
 * uninitialised and notes that the child holds the parent's state. The
 * child's C_Initialize then wipes and frees what the module allocated on the
 * host (the object store, the operations' state and buffers, find cursors and
 * owned lists) and drops the SDK handles; its C_Login opens a partition handle
 * and a device session of its own. That is less than CKF_INTERFACE_FORK_SAFE
 * promises (inherited sessions usable in the child), so no interface sets it.
 *
 * Until that C_Initialize the child holds a copy of the parent's state. What
 * the SDK keeps for the dropped handles (its sessions, keys and streams, and
 * the CBC stream parameters its context points into) stays in the child's
 * memory until it execs or exits: the SDK frees it only through device calls.
 *
 * The prepare handler takes the module lock, so fork() waits until no thread
 * is inside a module call and no SDK or store call is cut in half; the
 * child's copy of the lock is then held by its one thread, which the child
 * handler releases. The first C_Initialize after the module is loaded
 * registers the handlers, before it takes the lock. Before then, C_Finalize
 * and the entry points that check for initialisation under the lock still
 * take it briefly: a fork while another thread is in one of them runs no
 * handler, and the child's C_Initialize waits forever on its copy of the
 * lock. A failed registration is not retried, so every later C_Initialize in
 * the process fails too. Unloading the module relies on the C library: glibc
 * drops a module's handlers when it unloads the module, and musl never
 * unloads one.
 */
static pthread_once_t atfork_once = PTHREAD_ONCE_INIT;
static int atfork_rc = 0; /* set once by register_atfork; pthread_once orders the read */
static bool atfork_inherited = false; /* set by the child handler */
/* The child holds the parent's module state, which its C_Initialize releases.
 * A grandchild forked before that C_Initialize holds it too. */
static bool fork_state_inherited = false;

static void atfork_prepare(void)
{
    tsra_pkcs11_lock();
}

static void atfork_parent(void)
{
    tsra_pkcs11_unlock();
}

static void atfork_child(void)
{
    atfork_inherited = true;
    fork_state_inherited = fork_state_inherited || g_tsra_pkcs11.initialized;
    g_tsra_pkcs11.initialized = false;
    tsra_pkcs11_unlock();
}

/* In a forked child: wipe and free the module state the parent left on the
 * host, without an SDK call (see above). The sessions go first: their find
 * cursors belong to the store. */
static void release_inherited_state(void)
{
    for (size_t i = 0; i < TSRA_PKCS11_MAX_SESSIONS; i++)
    {
        if (g_tsra_pkcs11.sessions[i].in_use)
        {
            tsra_pkcs11_session_forget(&g_tsra_pkcs11.sessions[i]);
        }
    }
    if (g_tsra_pkcs11.store.ctx != NULL)
    {
        g_tsra_pkcs11.store.ops->teardown(g_tsra_pkcs11.store.ctx);
        g_tsra_pkcs11.store.ctx = NULL;
    }
}

static void register_atfork(void)
{
    /* glibc runs this again in a child forked while another thread ran it. If
     * the handlers ran in that child, they are registered there already, and a
     * second set would take the module lock twice in the child's next fork. */
    if (!atfork_inherited)
    {
        atfork_rc = pthread_atfork(atfork_prepare, atfork_parent, atfork_child);
    }
}

CK_RV C_Initialize(CK_VOID_PTR pInitArgs)
{
    if (pInitArgs != NULL_PTR)
    {
        CK_C_INITIALIZE_ARGS_PTR args = (CK_C_INITIALIZE_ARGS_PTR)pInitArgs;
        if (args->pReserved != NULL_PTR)
        {
            return CKR_ARGUMENTS_BAD;
        }
        /* The four mutex callbacks must be all-NULL or all-set. */
        int n = (args->CreateMutex != NULL) + (args->DestroyMutex != NULL) +
                (args->LockMutex != NULL) + (args->UnlockMutex != NULL);
        if ((n != 0) && (n != 4))
        {
            return CKR_ARGUMENTS_BAD;
        }
        /*
         * The module locks with its own pthread mutex only. With
         * CKF_OS_LOCKING_OK set, PKCS#11 lets it do so even when the caller
         * also supplies mutex callbacks; with the flag clear, the callbacks
         * are the only locking the caller allows, and a module that cannot
         * use them answers CKR_CANT_LOCK. CKF_LIBRARY_CANT_CREATE_OS_THREADS
         * needs nothing: neither the module nor the SDK starts a thread.
         */
        if ((n == 4) && ((args->flags & CKF_OS_LOCKING_OK) == 0))
        {
            return CKR_CANT_LOCK;
        }
    }

    /* Outside the module lock: fork() holds glibc's handler-list lock while the
     * prepare handler takes the module lock, so registering under the module
     * lock would take the two in the opposite order. */
    if (pthread_once(&atfork_once, register_atfork) != 0)
    {
        return CKR_GENERAL_ERROR; /* only for an invalid once control */
    }
    if (atfork_rc != 0)
    {
        return CKR_HOST_MEMORY; /* pthread_atfork fails only for lack of memory */
    }

    tsra_pkcs11_lock();
    if (g_tsra_pkcs11.initialized)
    {
        tsra_pkcs11_unlock();
        return CKR_CRYPTOKI_ALREADY_INITIALIZED;
    }

    if (fork_state_inherited)
    {
        release_inherited_state();
        fork_state_inherited = false;
    }
    memset(g_tsra_pkcs11.slots, 0, sizeof(g_tsra_pkcs11.slots));
    memset(g_tsra_pkcs11.sessions, 0, sizeof(g_tsra_pkcs11.sessions));
    g_tsra_pkcs11.slot_count = 0;
    g_tsra_pkcs11.next_session_handle = 1;

    /* Load the configuration before building the store: the persistent file
     * backend is opt-in and needs its root dir; without it the store stays in
     * memory. */
    tsra_pkcs11_config cfg;
    CK_RV rv = tsra_pkcs11_config_load(&cfg);
    log_enabled = cfg.debug;
    g_tsra_pkcs11.default_pin = cfg.default_pin_set;
    memcpy(g_tsra_pkcs11.resiliency_dir, cfg.resiliency_dir, sizeof(g_tsra_pkcs11.resiliency_dir));
    if (rv != CKR_OK)
    {
        TSRA_PKCS11_LOG("C_Initialize: configuration refused: %s", cfg.error);
    }
    /* Recovery after a reset is always on and needs the directory, so an
     * unusable one fails here rather than at the first reset. */
    else if (tsra_pkcs11_store_dir_ensure(cfg.resiliency_dir) != CKR_OK)
    {
        TSRA_PKCS11_LOG(
            "C_Initialize: resiliency dir %s unusable: it must be a directory this user owns "
            "with mode 0700, or absent with an existing parent",
            cfg.resiliency_dir
        );
        rv = CKR_GENERAL_ERROR;
    }
    else if (cfg.store_persist)
    {
        rv = tsra_pkcs11_objstore_file_create(&g_tsra_pkcs11.store, &cfg, &STORE_CIPHER);
        if (rv != CKR_OK)
        {
            TSRA_PKCS11_LOG(
                "C_Initialize: store dir %s unusable (rv 0x%lx): it must be a directory this "
                "user owns with mode 0700, or absent with an existing parent",
                cfg.store_dir,
                (unsigned long)rv
            );
        }
    }
    else
    {
        rv = tsra_pkcs11_objstore_mem_create(&g_tsra_pkcs11.store);
    }
    /* The config carries credential bytes and is only needed to select and seed
     * the store; wipe it before any return (error paths included). */
    tsra_pkcs11_config_clear(&cfg);
    if (rv != CKR_OK)
    {
        tsra_pkcs11_unlock();
        return rv;
    }

    int32_t n_slots = tsra_pkcs11_hsm_enumerate_slots();
    if (n_slots < 0)
    {
        g_tsra_pkcs11.store.ops->teardown(g_tsra_pkcs11.store.ctx);
        g_tsra_pkcs11.store.ctx = NULL;
        tsra_pkcs11_unlock();
        TSRA_PKCS11_LOG("C_Initialize: slot enumeration failed");
        return CKR_FUNCTION_FAILED;
    }
    g_tsra_pkcs11.slot_count = (CK_ULONG)n_slots;
    g_tsra_pkcs11.initialized = true;
    tsra_pkcs11_unlock();

    TSRA_PKCS11_LOG("C_Initialize: OK (%d slot(s))", n_slots);
    return CKR_OK;
}

CK_RV C_Finalize(CK_VOID_PTR pReserved)
{
    if (pReserved != NULL_PTR)
    {
        return CKR_ARGUMENTS_BAD;
    }
    tsra_pkcs11_lock();
    if (!g_tsra_pkcs11.initialized)
    {
        tsra_pkcs11_unlock();
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }

    for (size_t i = 0; i < TSRA_PKCS11_MAX_SESSIONS; i++)
    {
        if (g_tsra_pkcs11.sessions[i].in_use)
        {
            tsra_pkcs11_session_reset_op(&g_tsra_pkcs11.sessions[i]);
            /* The store is torn down below anyway; this frees the lists. */
            tsra_pkcs11_session_destroy_owned(&g_tsra_pkcs11.sessions[i]);
            g_tsra_pkcs11.sessions[i].in_use = false;
        }
    }
    /* HSM login sessions are token-wide; close them per slot before closing the
     * partitions. */
    for (CK_ULONG i = 0; i < g_tsra_pkcs11.slot_count; i++)
    {
        tsra_pkcs11_hsm_logout(g_tsra_pkcs11.slots[i].hsm_session);
        g_tsra_pkcs11.slots[i].hsm_session = 0;
        g_tsra_pkcs11.slots[i].user_logged_in = false;
    }
    tsra_pkcs11_hsm_close_all();
    if (g_tsra_pkcs11.store.ctx != NULL)
    {
        /* Flush the store before tearing it down. Backends that write through
         * (or hold nothing durable) have nothing to do; persist is NULL on the
         * in-memory backend. It is a barrier, so its result does not change the
         * C_Finalize outcome. */
        if (g_tsra_pkcs11.store.ops->persist != NULL)
        {
            (void)g_tsra_pkcs11.store.ops->persist(g_tsra_pkcs11.store.ctx);
        }
        g_tsra_pkcs11.store.ops->teardown(g_tsra_pkcs11.store.ctx);
        g_tsra_pkcs11.store.ctx = NULL;
    }
    g_tsra_pkcs11.initialized = false;
    tsra_pkcs11_unlock();
    TSRA_PKCS11_LOG("C_Finalize: OK");
    return CKR_OK;
}

CK_RV C_GetInfo(CK_INFO_PTR pInfo)
{
    if (!g_tsra_pkcs11.initialized)
    {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if (pInfo == NULL_PTR)
    {
        return CKR_ARGUMENTS_BAD;
    }
    memset(pInfo, 0, sizeof(*pInfo));
    pInfo->cryptokiVersion.major = TSRA_PKCS11_CK_MAJOR;
    pInfo->cryptokiVersion.minor = TSRA_PKCS11_CK_MINOR;
    tsra_pkcs11_pad_str(
        pInfo->manufacturerID,
        sizeof(pInfo->manufacturerID),
        TSRA_PKCS11_MANUFACTURER
    );
    pInfo->flags = 0;
    tsra_pkcs11_pad_str(
        pInfo->libraryDescription,
        sizeof(pInfo->libraryDescription),
        TSRA_PKCS11_LIBRARY_DESC
    );
    pInfo->libraryVersion.major = TSRA_PKCS11_LIB_MAJOR;
    pInfo->libraryVersion.minor = TSRA_PKCS11_LIB_MINOR;
    return CKR_OK;
}
