// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/*
 * Unit test for the SDK's resiliency callbacks (src/tsra_pkcs11_resiliency.c),
 * called through the configuration tsra_pkcs11_res_config fills, as the SDK
 * calls them. No device, no libcrypto; the SDK header is the committed
 * api/native/include/tsra_api.h under the name tsra.h (build_units.sh links
 * it into sdk/):
 *
 *   gcc -I ../include/pkcs11-v3.1 -I ../src -I sdk \
 *       resiliency_test.c ../src/tsra_pkcs11_resiliency.c \
 *       ../src/tsra_pkcs11_store_io.c -o resiliency_test && ./resiliency_test
 *
 * Covers: every member of the configuration set; the slot directories (slot 0
 * is the root, slot N a "slot-<N>" subdirectory, created 0700; a symbolic link,
 * a directory others can read and a path that does not fit refused, each
 * keeping the directory the slot had); the storage read in its two-call form
 * (not found, the sizing call, a short buffer, the fill) and a file the store
 * refuses (a directory, a symbolic link) reported as INTERNAL_ERROR, never
 * NOT_FOUND, as is every key once the directory is removed or replaced by a
 * symbolic link; write, clear and a bad key name; the lock (exclusive across
 * processes, shown with a child that holds it; not reentrant; unlock without
 * lock; a no-op while the login sequence holds it); the masked owner backup key
 * (missing or short is INTERNAL_ERROR, two-call fill); and a NULL context
 * refused by every callback.
 */

/* _DEFAULT_SOURCE for flock(2) and symlink(2), _XOPEN_SOURCE for nftw(3). */
#define _DEFAULT_SOURCE
#define _XOPEN_SOURCE 700

#include "tsra.h"
#include "tsra_pkcs11_resiliency.h"
#include "tsra_pkcs11_store_io.h"

#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_fail = 0;
static int g_checks = 0;

#define CHECK(cond, msg)                                                                           \
    do                                                                                             \
    {                                                                                              \
        g_checks++;                                                                                \
        if (cond)                                                                                  \
        {                                                                                          \
            printf("  ok   : %s\n", (msg));                                                        \
        }                                                                                          \
        else                                                                                       \
        {                                                                                          \
            printf("  FAIL : %s\n", (msg));                                                        \
            g_fail = 1;                                                                            \
        }                                                                                          \
    } while (0)

/* A masked owner backup key as the simulator hands it out (244 bytes). */
#define P11_TEST_MOBK_LEN 244
/* Its fill byte, and a stored key's: any value, two different ones. */
#define P11_TEST_MOBK_FILL 0x6D
#define P11_TEST_KEY_FILL 0x3C
/* A stored key of any length, and a read buffer with room to spare. */
#define P11_TEST_KEY_LEN 40
#define P11_TEST_BUF_LEN (2 * P11_TEST_KEY_LEN)
/* What a reused configuration struct holds before the fill: not NULL. */
#define P11_TEST_STALE_FILL 0xA5
/* Room for '/' and a file name after a directory path. */
#define P11_TEST_NAME_ROOM 64
/* Directories nftw may hold open while it removes the test tree (two levels). */
#define P11_TEST_NFTW_FDS 4

static tsra_pkcs11_res_t g_res;
static struct tsra_resiliency_config g_cfg;

/* Whether `dir`/.lock can be flocked from a new descriptor right now. */
static bool lock_is_free(const char *dir)
{
    char path[TSRA_PKCS11_PATH_LEN + P11_TEST_NAME_ROOM];
    snprintf(path, sizeof(path), "%s/.lock", dir);
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0)
    {
        return false;
    }
    bool free_now = (flock(fd, LOCK_EX | LOCK_NB) == 0);
    close(fd);
    return free_now;
}

static bool write_raw(const char *dir, const char *name, unsigned char fill, size_t len)
{
    char path[TSRA_PKCS11_PATH_LEN + P11_TEST_NAME_ROOM];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (f == NULL)
    {
        return false;
    }
    bool ok = true;
    for (size_t i = 0; ok && (i < len); i++)
    {
        ok = (fputc(fill, f) != EOF);
    }
    return (fclose(f) == 0) && ok;
}

static int remove_entry(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
    (void)st;
    (void)flag;
    (void)ftw;
    return remove(path);
}

static void test_config(void)
{
    printf("== configuration ==\n");
    static const struct tsra_pota_callback_ops pota = { NULL };
    memset(&g_cfg, P11_TEST_STALE_FILL, sizeof(g_cfg));
    tsra_pkcs11_res_config(&g_res, &pota, &g_cfg);
    CHECK(g_cfg.ctx == &g_res, "the context is the slot's");
    CHECK(
        (g_cfg.storage_ops.read != NULL) && (g_cfg.storage_ops.write != NULL) &&
            (g_cfg.storage_ops.clear != NULL),
        "every storage callback is set"
    );
    CHECK(
        (g_cfg.lock_ops.lock != NULL) && (g_cfg.lock_ops.unlock != NULL),
        "both lock callbacks are set"
    );
    CHECK(g_cfg.pota_callback_ops == &pota, "the endorsement callback is the caller's");
    CHECK(
        (g_cfg.mobk_callback_ops != NULL) && (g_cfg.mobk_callback_ops->get_mobk != NULL),
        "the masked owner backup key callback is set"
    );
}

static void test_dirs(const char *root)
{
    printf("== slot directories ==\n");
    char res_root[TSRA_PKCS11_PATH_LEN];
    snprintf(res_root, sizeof(res_root), "%s/res", root);
    tsra_pkcs11_res_t r = { .lock_fd = -1 };
    struct stat st;
    CHECK(
        (tsra_pkcs11_res_dir(&r, res_root, 0) == CKR_OK) && (strcmp(r.dir, res_root) == 0) &&
            (lstat(res_root, &st) == 0) && ((st.st_mode & 07777) == 0700),
        "slot 0 is the root, created 0700"
    );
    char slot3[TSRA_PKCS11_PATH_LEN + P11_TEST_NAME_ROOM];
    snprintf(slot3, sizeof(slot3), "%s/slot-3", res_root);
    CHECK(
        (tsra_pkcs11_res_dir(&r, res_root, 3) == CKR_OK) && (strcmp(r.dir, slot3) == 0) &&
            (lstat(slot3, &st) == 0) && ((st.st_mode & 07777) == 0700),
        "slot 3 is slot-3 inside it, created 0700"
    );

    char open_dir[TSRA_PKCS11_PATH_LEN];
    snprintf(open_dir, sizeof(open_dir), "%s/open", root);
    CHECK(
        (mkdir(open_dir, 0700) == 0) && (tsra_pkcs11_res_dir(&r, open_dir, 0) == CKR_OK),
        "an owner-only directory is taken (the positive control)"
    );
    CHECK(
        (chmod(open_dir, 0750) == 0) &&
            (tsra_pkcs11_res_dir(&r, open_dir, 0) == CKR_FUNCTION_FAILED),
        "a directory the group can read -> CKR_FUNCTION_FAILED"
    );
    char link_dir[TSRA_PKCS11_PATH_LEN];
    snprintf(link_dir, sizeof(link_dir), "%s/link", root);
    CHECK(
        (symlink(res_root, link_dir) == 0) &&
            (tsra_pkcs11_res_dir(&r, link_dir, 0) == CKR_FUNCTION_FAILED),
        "a symbolic link to a good directory -> CKR_FUNCTION_FAILED"
    );
    static char long_root[TSRA_PKCS11_PATH_LEN];
    memset(long_root, 'a', sizeof(long_root) - 1);
    long_root[0] = '/';
    long_root[sizeof(long_root) - 1] = '\0';
    CHECK(
        tsra_pkcs11_res_dir(&r, long_root, 1) == CKR_FUNCTION_FAILED,
        "a slot directory that does not fit -> CKR_FUNCTION_FAILED"
    );
    CHECK(strcmp(r.dir, open_dir) == 0, "every refusal keeps the directory the slot had");
    unlink(link_dir);
    rmdir(open_dir);
    rmdir(slot3);
}

static void test_storage(const char *dir)
{
    printf("== storage ==\n");
    unsigned char buf[P11_TEST_BUF_LEN];
    struct tsra_buffer v = { NULL, 0 };
    CHECK(
        g_cfg.storage_ops.read(&g_res, "tsra_bmk", &v) == TSRA_STATUS_NOT_FOUND,
        "a missing key -> NOT_FOUND"
    );

    unsigned char value[P11_TEST_KEY_LEN];
    memset(value, P11_TEST_KEY_FILL, sizeof(value));
    struct tsra_buffer in = { value, sizeof(value) };
    CHECK(g_cfg.storage_ops.write(&g_res, "tsra_bmk", &in) == TSRA_STATUS_SUCCESS, "write a key");
    char path[TSRA_PKCS11_PATH_LEN + P11_TEST_NAME_ROOM];
    snprintf(path, sizeof(path), "%s/tsra_bmk", dir);
    struct stat st;
    CHECK(
        (lstat(path, &st) == 0) && S_ISREG(st.st_mode) && ((st.st_mode & 07777) == 0600),
        "the key is a 0600 file named as the key"
    );

    v.ptr = NULL;
    v.len = 0;
    CHECK(
        (g_cfg.storage_ops.read(&g_res, "tsra_bmk", &v) == TSRA_STATUS_BUFFER_TOO_SMALL) &&
            (v.len == sizeof(value)),
        "the sizing call -> BUFFER_TOO_SMALL with the length"
    );
    v.ptr = buf;
    v.len = sizeof(value) - 1;
    CHECK(
        (g_cfg.storage_ops.read(&g_res, "tsra_bmk", &v) == TSRA_STATUS_BUFFER_TOO_SMALL) &&
            (v.len == sizeof(value)),
        "a buffer one byte short -> BUFFER_TOO_SMALL with the length"
    );
    memset(buf, 0, sizeof(buf));
    v.len = sizeof(buf);
    CHECK(
        (g_cfg.storage_ops.read(&g_res, "tsra_bmk", &v) == TSRA_STATUS_SUCCESS) &&
            (v.len == sizeof(value)) && (memcmp(buf, value, sizeof(value)) == 0),
        "the fill returns the bytes and their length"
    );

    struct tsra_buffer bad = { value, sizeof(value) };
    CHECK(
        (g_cfg.storage_ops.write(&g_res, "a/b", &bad) == TSRA_STATUS_INVALID_ARGUMENT) &&
            (g_cfg.storage_ops.read(&g_res, "..", &v) == TSRA_STATUS_INVALID_ARGUMENT),
        "a key that is not one file name -> INVALID_ARGUMENT"
    );
    unsigned char *big = calloc(1, P11_STORE_MAX_FILE_SIZE + 1);
    struct tsra_buffer huge = { big, P11_STORE_MAX_FILE_SIZE + 1 };
    CHECK(
        (big != NULL) &&
            (g_cfg.storage_ops.write(&g_res, "tsra_muk", &huge) == TSRA_STATUS_INTERNAL_ERROR),
        "a value over the store's file limit -> INTERNAL_ERROR"
    );
    free(big);

    /* A key the store cannot read must fail the restore, not look absent. */
    snprintf(path, sizeof(path), "%s/tsra_muk", dir);
    v.ptr = NULL;
    v.len = 0;
    CHECK(
        (mkdir(path, 0700) == 0) &&
            (g_cfg.storage_ops.read(&g_res, "tsra_muk", &v) == TSRA_STATUS_INTERNAL_ERROR),
        "a directory under the key's name -> INTERNAL_ERROR, not NOT_FOUND"
    );
    rmdir(path);
    char target[TSRA_PKCS11_PATH_LEN + P11_TEST_NAME_ROOM];
    snprintf(target, sizeof(target), "%s/tsra_bmk", dir);
    CHECK(
        (symlink(target, path) == 0) &&
            (g_cfg.storage_ops.read(&g_res, "tsra_muk", &v) == TSRA_STATUS_INTERNAL_ERROR),
        "a symbolic link under the key's name -> INTERNAL_ERROR, not NOT_FOUND"
    );
    unlink(path);

    CHECK(
        (g_cfg.storage_ops.clear(&g_res, "tsra_bmk") == TSRA_STATUS_SUCCESS) &&
            (g_cfg.storage_ops.read(&g_res, "tsra_bmk", &v) == TSRA_STATUS_NOT_FOUND),
        "clear removes the key"
    );
    CHECK(
        g_cfg.storage_ops.clear(&g_res, "tsra_bmk") == TSRA_STATUS_SUCCESS,
        "clearing a missing key succeeds"
    );
}

/* A missing key reads as absent only while the directory itself is there. */
static void test_vanished_dir(const char *root)
{
    printf("== a vanished directory ==\n");
    char gone[TSRA_PKCS11_PATH_LEN];
    snprintf(gone, sizeof(gone), "%s/gone", root);
    tsra_pkcs11_res_t r = { .lock_fd = -1 };
    struct tsra_buffer v = { NULL, 0 };
    CHECK(
        (tsra_pkcs11_res_dir(&r, gone, 0) == CKR_OK) &&
            (g_cfg.storage_ops.read(&r, "tsra_bmk", &v) == TSRA_STATUS_NOT_FOUND),
        "a key missing from the directory -> NOT_FOUND (the positive control)"
    );
    CHECK(
        (rmdir(gone) == 0) &&
            (g_cfg.storage_ops.read(&r, "tsra_bmk", &v) == TSRA_STATUS_INTERNAL_ERROR),
        "the directory removed -> INTERNAL_ERROR, never NOT_FOUND"
    );
    char other[TSRA_PKCS11_PATH_LEN];
    snprintf(other, sizeof(other), "%s/other", root);
    CHECK(
        (mkdir(other, 0700) == 0) && (symlink(other, gone) == 0) &&
            (g_cfg.storage_ops.read(&r, "tsra_bmk", &v) == TSRA_STATUS_INTERNAL_ERROR),
        "the directory replaced by a symbolic link to an empty one -> INTERNAL_ERROR"
    );
    unlink(gone);
    rmdir(other);
}

/* Once the masked owner backup key is stored, a missing backup masking key
 * is lost: NOT_FOUND would let the device make a new masking key. */
static void test_lost_bmk(const char *root)
{
    printf("== a lost backup masking key ==\n");
    char dir[TSRA_PKCS11_PATH_LEN];
    snprintf(dir, sizeof(dir), "%s/lost", root);
    tsra_pkcs11_res_t r = { .lock_fd = -1 };
    struct tsra_buffer v = { NULL, 0 };
    CHECK(
        (tsra_pkcs11_res_dir(&r, dir, 0) == CKR_OK) &&
            (g_cfg.storage_ops.read(&r, TSRA_PKCS11_RES_BMK, &v) == TSRA_STATUS_NOT_FOUND),
        "before the first provisioning -> NOT_FOUND (the positive control)"
    );
    unsigned char mobk[P11_TEST_MOBK_LEN];
    memset(mobk, P11_TEST_MOBK_FILL, sizeof(mobk));
    CHECK(
        (tsra_pkcs11_res_mobk_write(&r, mobk, sizeof(mobk)) == CKR_OK) &&
            (g_cfg.storage_ops.read(&r, TSRA_PKCS11_RES_BMK, &v) == TSRA_STATUS_INTERNAL_ERROR),
        "with the masked owner backup key stored -> INTERNAL_ERROR, never NOT_FOUND"
    );
    CHECK(
        (g_cfg.storage_ops.read(&r, "tsra_muk", &v) == TSRA_STATUS_NOT_FOUND) &&
            (g_cfg.storage_ops.read(&r, "tsra_epoch", &v) == TSRA_STATUS_NOT_FOUND),
        "the masked unwrapping key and the epoch may still be missing"
    );
    char path[TSRA_PKCS11_PATH_LEN + P11_TEST_NAME_ROOM];
    snprintf(path, sizeof(path), "%s/%s", dir, TSRA_PKCS11_RES_MOBK);
    CHECK(
        (unlink(path) == 0) && (mkdir(path, 0700) == 0) &&
            (g_cfg.storage_ops.read(&r, TSRA_PKCS11_RES_BMK, &v) == TSRA_STATUS_INTERNAL_ERROR),
        "a masked owner backup key that cannot be read counts as stored"
    );

    /* The SDK restores with the masked owner backup key it keeps in memory,
     * so after a provisioning or registration mobk.bin may be gone too. */
    char after[TSRA_PKCS11_PATH_LEN];
    snprintf(after, sizeof(after), "%s/registered", root);
    tsra_pkcs11_res_t reg = { .lock_fd = -1, .registered = true };
    CHECK(
        (tsra_pkcs11_res_dir(&reg, after, 0) == CKR_OK) &&
            (g_cfg.storage_ops.read(&reg, TSRA_PKCS11_RES_BMK, &v) == TSRA_STATUS_INTERNAL_ERROR),
        "after a tsra_part_init on the context -> INTERNAL_ERROR without mobk.bin too"
    );
}

static void test_lock(const char *dir)
{
    printf("== lock ==\n");
    CHECK(
        (g_cfg.lock_ops.lock(&g_res) == TSRA_STATUS_SUCCESS) && (g_res.lock_fd >= 0) &&
            !lock_is_free(dir),
        "lock takes the directory's flock"
    );
    CHECK(
        g_cfg.lock_ops.lock(&g_res) == TSRA_STATUS_INTERNAL_ERROR,
        "a second lock -> INTERNAL_ERROR (not reentrant)"
    );
    CHECK(
        (g_cfg.lock_ops.unlock(&g_res) == TSRA_STATUS_SUCCESS) && (g_res.lock_fd == -1) &&
            lock_is_free(dir),
        "unlock releases it"
    );
    CHECK(
        g_cfg.lock_ops.unlock(&g_res) == TSRA_STATUS_INTERNAL_ERROR,
        "unlock without lock -> INTERNAL_ERROR"
    );

    /* A child takes the lock through the callback and holds it until told. */
    int up[2];
    int down[2];
    bool piped = (pipe(up) == 0) && (pipe(down) == 0);
    pid_t pid = piped ? fork() : -1;
    if (pid == 0)
    {
        close(up[0]);
        close(down[1]);
        char c = 0;
        int code = (g_cfg.lock_ops.lock(&g_res) == TSRA_STATUS_SUCCESS) ? 0 : 1;
        code |= (write(up[1], "l", 1) == 1) ? 0 : 2;
        code |= (read(down[0], &c, 1) == 1) ? 0 : 4;
        code |= (g_cfg.lock_ops.unlock(&g_res) == TSRA_STATUS_SUCCESS) ? 0 : 8;
        _exit(code);
    }
    if (piped)
    {
        /* A child that dies early then ends the parent's read instead of
         * leaving it waiting. */
        close(up[1]);
        close(down[0]);
    }
    char c = 0;
    CHECK(
        (pid > 0) && (read(up[0], &c, 1) == 1) && !lock_is_free(dir),
        "another process's lock holds the flock"
    );
    int status = -1;
    CHECK(
        (write(down[1], "u", 1) == 1) && (waitpid(pid, &status, 0) == pid) && WIFEXITED(status) &&
            (WEXITSTATUS(status) == 0),
        "the child locked and unlocked cleanly"
    );
    CHECK(
        (g_cfg.lock_ops.lock(&g_res) == TSRA_STATUS_SUCCESS) &&
            (g_cfg.lock_ops.unlock(&g_res) == TSRA_STATUS_SUCCESS),
        "after its release this process locks"
    );
    if (piped)
    {
        close(up[0]);
        close(down[1]);
    }

    /* While C_Login's sequence holds the flock, the callbacks do not touch it. */
    CHECK(
        (tsra_pkcs11_res_sequence_begin(&g_res) == CKR_OK) && !lock_is_free(dir),
        "the login sequence takes the flock"
    );
    int held = g_res.lock_fd;
    CHECK(
        (g_cfg.lock_ops.lock(&g_res) == TSRA_STATUS_SUCCESS) && (g_res.lock_fd == held) &&
            (g_cfg.lock_ops.unlock(&g_res) == TSRA_STATUS_SUCCESS) && (g_res.lock_fd == held) &&
            !lock_is_free(dir),
        "lock and unlock inside the sequence change nothing"
    );
    CHECK(
        tsra_pkcs11_res_sequence_begin(&g_res) == CKR_ARGUMENTS_BAD,
        "a second sequence -> CKR_ARGUMENTS_BAD"
    );
    tsra_pkcs11_res_sequence_end(&g_res);
    CHECK((g_res.lock_fd == -1) && lock_is_free(dir), "the end of the sequence releases it");
    tsra_pkcs11_res_sequence_end(&g_res);
    CHECK(g_res.lock_fd == -1, "a second end is a no-op");
}

static void test_mobk(const char *dir)
{
    printf("== masked owner backup key ==\n");
    struct tsra_buffer v = { NULL, 0 };
    tsra_status (*get_mobk)(void *, struct tsra_buffer *) = g_cfg.mobk_callback_ops->get_mobk;
    CHECK(
        get_mobk(&g_res, &v) == TSRA_STATUS_INTERNAL_ERROR,
        "a missing file -> INTERNAL_ERROR, which fails the restore before the device"
    );
    unsigned char *out = (unsigned char *)1;
    size_t len = 1;
    CHECK(
        (tsra_pkcs11_res_mobk_read(&g_res, &out, &len) == CKR_OK) && (out == NULL) && (len == 0),
        "reading a missing file is CKR_OK with no bytes"
    );

    unsigned char mobk[P11_TEST_MOBK_LEN];
    memset(mobk, P11_TEST_MOBK_FILL, sizeof(mobk));
    CHECK(
        tsra_pkcs11_res_mobk_write(&g_res, mobk, P11_OBK_LEN - 1) == CKR_ARGUMENTS_BAD,
        "a key shorter than an owner backup key is not written"
    );
    CHECK(
        write_raw(dir, TSRA_PKCS11_RES_MOBK, P11_TEST_MOBK_FILL, P11_OBK_LEN - 1) &&
            (get_mobk(&g_res, &v) == TSRA_STATUS_INTERNAL_ERROR) &&
            (tsra_pkcs11_res_mobk_read(&g_res, &out, &len) == CKR_FUNCTION_FAILED) && (out == NULL),
        "a 47-byte file -> INTERNAL_ERROR, and CKR_FUNCTION_FAILED to the module"
    );

    CHECK(
        tsra_pkcs11_res_mobk_write(&g_res, mobk, sizeof(mobk)) == CKR_OK,
        "store a masked owner backup key"
    );
    v.ptr = NULL;
    v.len = 0;
    CHECK(
        (get_mobk(&g_res, &v) == TSRA_STATUS_BUFFER_TOO_SMALL) && (v.len == sizeof(mobk)),
        "the sizing call -> BUFFER_TOO_SMALL with the length"
    );
    unsigned char buf[P11_TEST_MOBK_LEN];
    memset(buf, 0, sizeof(buf));
    v.ptr = buf;
    CHECK(
        (get_mobk(&g_res, &v) == TSRA_STATUS_SUCCESS) && (v.len == sizeof(mobk)) &&
            (memcmp(buf, mobk, sizeof(mobk)) == 0),
        "the fill returns the stored key"
    );
    CHECK(
        (tsra_pkcs11_res_mobk_read(&g_res, &out, &len) == CKR_OK) && (out != NULL) &&
            (len == sizeof(mobk)) && (memcmp(out, mobk, sizeof(mobk)) == 0),
        "the module reads the same key"
    );
    free(out);
}

static void test_null_context(void)
{
    printf("== NULL context ==\n");
    struct tsra_buffer v = { NULL, 0 };
    CHECK(
        (g_cfg.storage_ops.read(NULL, "k", &v) == TSRA_STATUS_INVALID_ARGUMENT) &&
            (g_cfg.storage_ops.write(NULL, "k", &v) == TSRA_STATUS_INVALID_ARGUMENT) &&
            (g_cfg.storage_ops.clear(NULL, "k") == TSRA_STATUS_INVALID_ARGUMENT) &&
            (g_cfg.lock_ops.lock(NULL) == TSRA_STATUS_INVALID_ARGUMENT) &&
            (g_cfg.lock_ops.unlock(NULL) == TSRA_STATUS_INVALID_ARGUMENT) &&
            (g_cfg.mobk_callback_ops->get_mobk(NULL, &v) == TSRA_STATUS_INVALID_ARGUMENT),
        "every callback refuses a NULL context with INVALID_ARGUMENT"
    );
    CHECK(
        (g_cfg.storage_ops.read(&g_res, NULL, &v) == TSRA_STATUS_INVALID_ARGUMENT) &&
            (g_cfg.storage_ops.read(&g_res, "k", NULL) == TSRA_STATUS_INVALID_ARGUMENT) &&
            (g_cfg.mobk_callback_ops->get_mobk(&g_res, NULL) == TSRA_STATUS_INVALID_ARGUMENT),
        "and a NULL key or buffer"
    );
}

int main(void)
{
    char root[] = "/tmp/tsra_pkcs11_resiliency_test.XXXXXX";
    if (mkdtemp(root) == NULL)
    {
        perror("mkdtemp");
        return 1;
    }
    g_res.lock_fd = -1;
    test_config();
    test_dirs(root);
    char dir[TSRA_PKCS11_PATH_LEN];
    snprintf(dir, sizeof(dir), "%s/res", root);
    if (tsra_pkcs11_res_dir(&g_res, dir, 0) != CKR_OK)
    {
        printf("cannot prepare %s\n", dir);
        return 1;
    }
    test_storage(dir);
    test_vanished_dir(root);
    test_lost_bmk(root);
    test_lock(dir);
    test_mobk(dir);
    test_null_context();

    if (nftw(root, remove_entry, P11_TEST_NFTW_FDS, FTW_DEPTH | FTW_PHYS) != 0)
    {
        printf("could not remove %s\n", root);
    }
    printf(
        g_fail ? "\nresiliency_test: FAILED (%d checks)\n"
               : "\nresiliency_test: all %d checks passed\n",
        g_checks
    );
    return g_fail;
}
