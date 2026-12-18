// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include "tsra_pkcs11_compat.h"
#include "tsra_pkcs11_config.h"

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif

/*
 * The SDK's resiliency callbacks for one partition handle: storage, lock and
 * the masked owner backup key, over the files of one resiliency directory
 * (tsra_pkcs11_store_io.h). The SDK keeps its own files there (tsra_bmk,
 * tsra_epoch, tsra_muk, the ".lock" it flocks) as in the OpenSSL provider's
 * resiliency storage, whose default directory is this one's too. The module
 * adds the masked owner backup key and the endorsement key pair under the
 * provider's default base names; the provider reads those from paths of its
 * own (relative to its working directory by default), not from this
 * directory, and it has no "slot-<N>" subdirectories. The endorsement
 * callback signs with libcrypto and lives in tsra_pkcs11_hsm.c.
 */

/* The masked owner backup key the device hands out at the first
 * provisioning, and the endorsement key pair (an ECPrivateKey DER and its
 * SubjectPublicKeyInfo DER). */
#define TSRA_PKCS11_RES_MOBK "mobk.bin"
#define TSRA_PKCS11_RES_POTA_PRIV "pota_private_key.der"
#define TSRA_PKCS11_RES_POTA_PUB "pota_public_key.der"

/* The SDK's name for the backup masking key (TSRA_STORAGE_BMK in
 * api/lib/src/resiliency.rs). */
#define TSRA_PKCS11_RES_BMK "tsra_bmk"

/*
 * The callback context of one slot, which lives as long as the slot's
 * partition handle. Every SDK call of the module runs under the module lock,
 * so the SDK runs these callbacks under it too: the fields need no lock of
 * their own.
 */
typedef struct
{
    char dir[TSRA_PKCS11_PATH_LEN]; /* this slot's resiliency directory */
    int lock_fd;                    /* the flock's descriptor while held, else -1 */
    bool sequence;                  /* C_Login holds the flock across its device calls */
    bool registered;                /* tsra_part_init succeeded here: tsra_bmk is stored */
} tsra_pkcs11_res_t;

struct tsra_resiliency_config;
struct tsra_pota_callback_ops;

/*
 * Point `r` at slot `slot`'s directory under `root` (slot 0 uses `root`
 * itself, as the OpenSSL provider does; slot N uses "slot-<N>" in it) and
 * create it owner-only. CKR_FUNCTION_FAILED when the path does not fit or the
 * directory is unusable (tsra_pkcs11_store_dir_ensure); `r` is then
 * unchanged. Leaves the lock fields alone.
 */
CK_RV tsra_pkcs11_res_dir(tsra_pkcs11_res_t *r, const char *root, CK_SLOT_ID slot);

/*
 * Take the directory's flock for C_Login's whole provisioning sequence, so a
 * second process that finds the partition provisioned waits until the first
 * has stored the masked owner backup key. While it is held, the lock callback
 * returns success without locking: the only SDK calls that run meanwhile are
 * the sequence's own. CKR_FUNCTION_FAILED when the lock file is unusable.
 * End it with tsra_pkcs11_res_sequence_end.
 */
CK_RV tsra_pkcs11_res_sequence_begin(tsra_pkcs11_res_t *r);

/* Release the flock of tsra_pkcs11_res_sequence_begin. No-op when none is
 * held. */
void tsra_pkcs11_res_sequence_end(tsra_pkcs11_res_t *r);

/*
 * Read the stored masked owner backup key into a fresh buffer (*out, *len),
 * which the caller wipes and frees. A missing file is CKR_OK with *out NULL.
 * CKR_FUNCTION_FAILED for a file shorter than an owner backup key, which no
 * device hands out, or an unreadable one.
 */
CK_RV tsra_pkcs11_res_mobk_read(const tsra_pkcs11_res_t *r, unsigned char **out, size_t *len);

/* Store the masked owner backup key, replacing an older one atomically. */
CK_RV tsra_pkcs11_res_mobk_write(const tsra_pkcs11_res_t *r, const unsigned char *mobk, size_t len);

/*
 * Fill `out` with every callback of the SDK's resiliency configuration, `r`
 * as their context and `pota` as the endorsement callback. `r` must stay
 * valid until the partition handle closes.
 */
void tsra_pkcs11_res_config(
    tsra_pkcs11_res_t *r,
    const struct tsra_pota_callback_ops *pota,
    struct tsra_resiliency_config *out
);

#ifdef __cplusplus
}
#endif
