// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/*
 * Standalone unit test for the object-store filesystem primitives
 * (src/tsra_pkcs11_store_io.c). Builds and links directly against that source, no
 * device and no libcrypto:
 *
 *   gcc -I ../include/pkcs11-v3.1 -I ../src \
 *       store_io_test.c ../src/tsra_pkcs11_store_io.c -o store_io_test && ./store_io_test
 *
 * Covers: directory create + owner-only verification, path-traversal rejection,
 * atomic write (0600, no leftover temp), read + two-call absence semantics,
 * idempotent unlink, oversize rejection, a write over the file size limit
 * refused as a full token, an empty file read as corrupt, the temp files of
 * other writers and crashes (the OpenSSL provider's included, one of them a
 * link to another file) neither removed nor written through, two processes
 * writing one name without a lock (every write succeeds and every read sees one
 * whole value; a single writer is the positive control), create refusing to
 * replace, FIFOs refused without blocking, and cross-process exclusion via the
 * advisory lock (K children each doing M locked read-modify-writes must total
 * exactly K*M, which a non-exclusive lock would miss by losing updates). The
 * directory fsync failures that writes and unlinks report need a failing
 * filesystem and are not provoked here.
 */

#define _DEFAULT_SOURCE

#include "tsra_pkcs11_store_io.h"

#include <dirent.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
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

static mode_t file_mode(const char *dir, const char *name)
{
    char path[8192];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    struct stat st;
    if (stat(path, &st) != 0)
    {
        return 0;
    }
    return st.st_mode & 07777;
}

static nlink_t file_links(const char *dir, const char *name)
{
    char path[8192];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    struct stat st;
    return (stat(path, &st) == 0) ? st.st_nlink : 0;
}

/* How many temp files of `name` (".<name>.<anything>tmp") `dir` holds. */
static int temps_of(const char *dir, const char *name)
{
    char pattern[P11_STORE_MAX_NAME_LEN + sizeof("..*tmp")];
    snprintf(pattern, sizeof(pattern), ".%s.*tmp", name);
    DIR *d = opendir(dir);
    if (d == NULL)
    {
        return -1;
    }
    int n = 0;
    for (struct dirent *e = readdir(d); e != NULL; e = readdir(d))
    {
        n += (fnmatch(pattern, e->d_name, 0) == 0);
    }
    closedir(d);
    return n;
}

/* Unlocked writes per writer in the cases below. */
#define P11_TEST_WRITES 100

/* The size of the values the unlocked writers below write. */
#define P11_TEST_VALUE_LEN 4096

/* One writer: `iters` unlocked writes of `name`, each a whole value of byte
 * `fill`; exits 0 when every write succeeded. */
static void child_write(const char *dir, const char *name, unsigned char fill, int iters)
{
    unsigned char value[P11_TEST_VALUE_LEN];
    memset(value, fill, sizeof(value));
    for (int i = 0; i < iters; i++)
    {
        if (tsra_pkcs11_store_write(dir, name, value, sizeof(value)) != CKR_OK)
        {
            _exit(1);
        }
    }
    _exit(0);
}

/* Start `writers` children writing `name` and read it until they are done.
 * True when every child succeeded, every read found one whole value, and at
 * least one read ran. */
static bool unlocked_writers(const char *dir, const char *name, int writers, int iters)
{
    unsigned char first[P11_TEST_VALUE_LEN];
    memset(first, 'a', sizeof(first));
    if (tsra_pkcs11_store_write(dir, name, first, sizeof(first)) != CKR_OK)
    {
        return false;
    }
    pid_t kids[2] = { 0, 0 };
    bool kids_ok = (writers >= 1) && (writers <= 2);
    for (int k = 0; kids_ok && (k < writers); k++)
    {
        kids[k] = fork();
        if (kids[k] == 0)
        {
            child_write(dir, name, (unsigned char)('b' + k), iters);
        }
        kids_ok = (kids[k] > 0);
    }
    bool whole = true;
    int reads = 0;
    int running = writers;
    while (running > 0)
    {
        unsigned char *buf = NULL;
        size_t len = 0;
        CK_RV rv = tsra_pkcs11_store_read(dir, name, &buf, &len);
        bool same = (rv == CKR_OK) && (buf != NULL) && (len == P11_TEST_VALUE_LEN);
        for (size_t i = 1; same && (i < len); i++)
        {
            same = (buf[i] == buf[0]);
        }
        whole = whole && same;
        reads++;
        free(buf);
        running = 0;
        for (int k = 0; k < writers; k++)
        {
            int st = 0;
            pid_t done = (kids[k] > 0) ? waitpid(kids[k], &st, WNOHANG) : -1;
            if (done == 0)
            {
                running++;
            }
            else if (kids[k] > 0)
            {
                kids_ok = kids_ok && (done == kids[k]) && WIFEXITED(st) && (WEXITSTATUS(st) == 0);
                kids[k] = 0; /* reaped */
            }
        }
    }
    return kids_ok && whole && (reads > 0);
}

/* One child: M iterations of lock -> read counter -> +1 -> write -> unlock. */
static void child_increment(const char *dir, int iters)
{
    for (int i = 0; i < iters; i++)
    {
        int fd = -1;
        if (tsra_pkcs11_store_lock(dir, &fd) != CKR_OK)
        {
            _exit(2);
        }
        unsigned char *buf = NULL;
        size_t len = 0;
        size_t val = 0;
        if (tsra_pkcs11_store_read(dir, "counter", &buf, &len) != CKR_OK)
        {
            tsra_pkcs11_store_unlock(fd);
            _exit(3);
        }
        if (buf != NULL && len == sizeof(val))
        {
            memcpy(&val, buf, sizeof(val));
        }
        free(buf);
        val++;
        /* Widen the read-modify-write window so a missing lock would race. */
        usleep(200);
        if (tsra_pkcs11_store_write(dir, "counter", (unsigned char *)&val, sizeof(val)) != CKR_OK)
        {
            tsra_pkcs11_store_unlock(fd);
            _exit(4);
        }
        tsra_pkcs11_store_unlock(fd);
    }
    _exit(0);
}

int main(void)
{
    char root[] = "/tmp/tsra_pkcs11_store_io_test.XXXXXX";
    if (mkdtemp(root) == NULL)
    {
        perror("mkdtemp");
        return 1;
    }
    char store[4096];
    snprintf(store, sizeof(store), "%s/store", root);
    printf("== store dir: %s ==\n", store);

    /* dir_ensure: create then idempotent, 0700. */
    CHECK(tsra_pkcs11_store_dir_ensure(store) == CKR_OK, "dir_ensure creates the store dir");
    CHECK(tsra_pkcs11_store_dir_ensure(store) == CKR_OK, "dir_ensure is idempotent when present");
    struct stat dst;
    CHECK(stat(store, &dst) == 0 && (dst.st_mode & 07777) == 0700, "store dir is 0700");
    char odd[4160];
    static const mode_t odd_modes[] = { 0500, 0300, 0600, 0750 };
    for (size_t i = 0; i < sizeof(odd_modes) / sizeof(odd_modes[0]); i++)
    {
        char msg[64];
        snprintf(odd, sizeof(odd), "%s/mode-%o", root, (unsigned)odd_modes[i]);
        snprintf(
            msg,
            sizeof(msg),
            "an existing %04o dir -> CKR_FUNCTION_FAILED",
            (unsigned)odd_modes[i]
        );
        /* chmod after mkdir: the umask must not change the mode under test. */
        CHECK(
            (mkdir(odd, 0700) == 0) && (chmod(odd, odd_modes[i]) == 0) &&
                (tsra_pkcs11_store_dir_ensure(odd) == CKR_FUNCTION_FAILED),
            msg
        );
    }

    /* path_join rejects traversal / separators, accepts a flat name. */
    char out[4608];
    CHECK(
        tsra_pkcs11_store_path_join(out, sizeof(out), store, "obj1") == CKR_OK,
        "path_join accepts flat name"
    );
    CHECK(
        tsra_pkcs11_store_path_join(out, sizeof(out), store, "a/b") == CKR_ARGUMENTS_BAD,
        "path_join rejects '/'"
    );
    CHECK(
        tsra_pkcs11_store_path_join(out, sizeof(out), store, "..") == CKR_ARGUMENTS_BAD,
        "path_join rejects '..'"
    );
    CHECK(
        tsra_pkcs11_store_path_join(out, sizeof(out), store, "../x") == CKR_ARGUMENTS_BAD,
        "path_join rejects '../x'"
    );
    CHECK(
        tsra_pkcs11_store_path_join(out, sizeof(out), store, "") == CKR_ARGUMENTS_BAD,
        "path_join rejects empty"
    );

    /* write + read round-trip, 0600, no leftover temp. */
    unsigned char payload[100];
    for (int i = 0; i < 100; i++)
    {
        payload[i] = (unsigned char)(i * 7 + 1);
    }
    CHECK(tsra_pkcs11_store_write(store, "obj1", payload, sizeof(payload)) == CKR_OK, "write obj1");
    CHECK(file_mode(store, "obj1") == 0600, "obj1 is 0600");
    CHECK(temps_of(store, "obj1") == 0, "no leftover temp after write");
    unsigned char *rd = NULL;
    size_t rdlen = 0;
    CHECK(
        tsra_pkcs11_store_read(store, "obj1", &rd, &rdlen) == CKR_OK && rd != NULL &&
            rdlen == sizeof(payload) && memcmp(rd, payload, sizeof(payload)) == 0,
        "read obj1 round-trips"
    );
    free(rd);

    /* missing file: CKR_OK with out == NULL (absence, not error). */
    rd = (unsigned char *)1;
    rdlen = 99;
    CHECK(
        tsra_pkcs11_store_read(store, "nope", &rd, &rdlen) == CKR_OK && rd == NULL && rdlen == 0,
        "read of missing file is absence, not error"
    );

    /* rewrite (overwrite) then unlink idempotently. */
    CHECK(
        tsra_pkcs11_store_write(store, "obj1", payload, 10) == CKR_OK,
        "overwrite obj1 (shorter)"
    );
    CHECK(
        tsra_pkcs11_store_read(store, "obj1", &rd, &rdlen) == CKR_OK && rdlen == 10,
        "overwrite took effect"
    );
    free(rd);
    CHECK(tsra_pkcs11_store_unlink(store, "obj1") == CKR_OK, "unlink obj1");
    CHECK(
        tsra_pkcs11_store_read(store, "obj1", &rd, &rdlen) == CKR_OK && rd == NULL,
        "obj1 gone after unlink"
    );
    CHECK(tsra_pkcs11_store_unlink(store, "obj1") == CKR_OK, "unlink is idempotent");

    /* oversize write rejected. */
    size_t big = P11_STORE_MAX_FILE_SIZE + 1;
    unsigned char *bigbuf = (unsigned char *)calloc(1, big);
    CHECK(
        bigbuf != NULL && tsra_pkcs11_store_write(store, "big", bigbuf, big) == CKR_DEVICE_MEMORY,
        "oversize write rejected (CKR_DEVICE_MEMORY)"
    );
    free(bigbuf);
    CHECK(
        tsra_pkcs11_store_write(store, "zero", payload, 0) == CKR_ARGUMENTS_BAD,
        "zero-length write rejected (the store never writes an empty file)"
    );

    /* A file size limit counts as a full token, as a full disk or quota does.
     * The limit stands in for a full disk, which needs root; it holds for root
     * too. With SIGXFSZ ignored the write fails with EFBIG. */
    CHECK(tsra_pkcs11_store_write(store, "capped", payload, 10) == CKR_OK, "write capped");
    struct rlimit saved;
    bool limited = (getrlimit(RLIMIT_FSIZE, &saved) == 0) && (signal(SIGXFSZ, SIG_IGN) != SIG_ERR);
    struct rlimit none = { 0, saved.rlim_max };
    limited = limited && (setrlimit(RLIMIT_FSIZE, &none) == 0);
    CK_RV capped_rv =
        limited ? tsra_pkcs11_store_write(store, "capped", payload, sizeof(payload)) : CKR_OK;
    limited = limited && (setrlimit(RLIMIT_FSIZE, &saved) == 0);
    CHECK(
        limited && (capped_rv == CKR_DEVICE_MEMORY),
        "write over the file size limit (EFBIG) -> CKR_DEVICE_MEMORY"
    );
    CHECK(
        (tsra_pkcs11_store_read(store, "capped", &rd, &rdlen) == CKR_OK) && (rdlen == 10) &&
            (temps_of(store, "capped") == 0),
        "the refused write keeps the old content and leaves no temp file"
    );
    free(rd);

    /* An empty file is corrupt, not absent. */
    char path[8192];
    snprintf(path, sizeof(path), "%s/empty", store);
    int efd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (efd >= 0)
    {
        close(efd);
    }
    rd = (unsigned char *)1;
    CHECK(
        efd >= 0 && tsra_pkcs11_store_read(store, "empty", &rd, &rdlen) == CKR_FUNCTION_FAILED &&
            rd == NULL,
        "read of an empty file -> CKR_FUNCTION_FAILED"
    );

    /* The temp files of other writers and of crashes are neither removed nor
     * written through: the OpenSSL provider's ".<name>.tmp", here a second
     * link to another file with mode 0644, and another writer's. */
    CHECK(
        tsra_pkcs11_store_write(store, "victim", payload, sizeof(payload)) == CKR_OK,
        "write victim"
    );
    char victim[8192];
    snprintf(victim, sizeof(victim), "%s/victim", store);
    snprintf(path, sizeof(path), "%s/.obj3.tmp", store);
    bool planted = (link(victim, path) == 0) && (chmod(path, 0644) == 0);
    static const char other[] = ".obj3.0123456789abcdef.tmp";
    snprintf(path, sizeof(path), "%s/%s", store, other);
    int pfd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    planted = planted && (pfd >= 0) && (write(pfd, "x", 1) == 1);
    if (pfd >= 0)
    {
        close(pfd);
    }
    CHECK(planted, "plant the provider's and another writer's temp file of obj3");
    CHECK(tsra_pkcs11_store_write(store, "obj3", payload, 10) == CKR_OK, "write obj3 next to them");
    CHECK(
        (tsra_pkcs11_store_read(store, ".obj3.tmp", &rd, &rdlen) == CKR_OK) && (rd != NULL) &&
            (rdlen == sizeof(payload)) && (file_links(store, "victim") == 2),
        "the provider's temp file stays a link to victim, which is untouched"
    );
    free(rd);
    CHECK(
        (tsra_pkcs11_store_read(store, other, &rd, &rdlen) == CKR_OK) && (rd != NULL) &&
            (rdlen == 1) && (rd[0] == 'x'),
        "the other writer's temp file keeps its content"
    );
    free(rd);
    CHECK(
        (file_mode(store, "obj3") == 0600) && (file_links(store, "obj3") == 1) &&
            (temps_of(store, "obj3") == 2),
        "obj3 is a fresh 0600 inode, and only the two planted temp files are left"
    );

    /* Two processes writing one name without a lock, as the SDK writes some
     * resiliency names: no write fails and no read sees a mix. A single writer
     * first, as the positive control. */
    CHECK(
        unlocked_writers(store, "w1", 1, P11_TEST_WRITES),
        "one writer: every write and read is whole"
    );
    CHECK(
        unlocked_writers(store, "w2", 2, P11_TEST_WRITES),
        "two writers: every write and read is whole"
    );

    /* create publishes a new name only. */
    CHECK(tsra_pkcs11_store_create(store, "c1", payload, 10) == CKR_OK, "create c1");
    CHECK(
        tsra_pkcs11_store_create(store, "c1", payload, sizeof(payload)) == CKR_FUNCTION_FAILED,
        "create over an existing c1 -> CKR_FUNCTION_FAILED"
    );
    CHECK(
        tsra_pkcs11_store_read(store, "c1", &rd, &rdlen) == CKR_OK && rdlen == 10 &&
            file_mode(store, "c1") == 0600 && file_links(store, "c1") == 1 &&
            (temps_of(store, "c1") == 0),
        "c1 kept its first content, one link, no leftover temp"
    );
    free(rd);

    /* FIFOs are refused, not waited on: a blocking open would hang the test
     * until the alarm fires. */
    alarm(10);
    snprintf(path, sizeof(path), "%s/fifo", store);
    CHECK(
        mkfifo(path, 0600) == 0 &&
            tsra_pkcs11_store_read(store, "fifo", &rd, &rdlen) == CKR_FUNCTION_FAILED,
        "read of a FIFO -> CKR_FUNCTION_FAILED"
    );
    char sub[4200];
    snprintf(sub, sizeof(sub), "%s/sub", store);
    snprintf(path, sizeof(path), "%s/.lock", sub);
    int lfd = -1;
    CHECK(
        tsra_pkcs11_store_dir_ensure(sub) == CKR_OK && mkfifo(path, 0600) == 0 &&
            tsra_pkcs11_store_lock(sub, &lfd) == CKR_FUNCTION_FAILED && lfd == -1,
        "a FIFO as .lock -> CKR_FUNCTION_FAILED"
    );
    alarm(0);

    /* cross-process exclusion: K children * M locked increments == K*M. */
    const int K = 4, M = 50;
    size_t zero = 0;
    CHECK(
        tsra_pkcs11_store_write(store, "counter", (unsigned char *)&zero, sizeof(zero)) == CKR_OK,
        "counter initialized to 0"
    );
    for (int k = 0; k < K; k++)
    {
        pid_t pid = fork();
        if (pid == 0)
        {
            child_increment(store, M);
        }
    }
    int status = 0, kids_ok = 1;
    for (int k = 0; k < K; k++)
    {
        int st = 0;
        wait(&st);
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
        {
            kids_ok = 0;
        }
    }
    (void)status;
    CHECK(kids_ok, "all lock children exited cleanly");
    unsigned char *cbuf = NULL;
    size_t clen = 0;
    size_t total = 0;
    if (tsra_pkcs11_store_read(store, "counter", &cbuf, &clen) == CKR_OK && cbuf != NULL &&
        clen == sizeof(total))
    {
        memcpy(&total, cbuf, sizeof(total));
    }
    free(cbuf);
    printf("  counter total = %zu (expect %d)\n", total, K * M);
    CHECK(
        total == (size_t)(K * M),
        "cross-process lock serialized all increments (no lost updates)"
    );

    printf(g_fail ? "\nSTORE_IO FAIL (%d checks)\n" : "\nSTORE_IO OK (%d checks)\n", g_checks);
    return g_fail;
}
