// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/// @file fault_tests.cpp
///
/// Faults the simulator and the host can make beyond the single resets of
/// reset_tests.cpp, each on a simulator of its own (utils/private_device.hpp)
/// with the work in children. reset_storm: four threads of one process and a
/// second process generate keys, encrypt in one shot and in parts, and sign
/// through five resets, each one inside a multi-part operation of every
/// thread; every call returns CKR_OK and every output is checked. kill: a
/// process killed while it holds the resiliency directory's lock does not
/// block the recovery that waits for it, and one killed while it encrypts
/// leaves the others working. store_fault: a write refused by a file size
/// limit (EFBIG, since the suite cannot fill a disk) fails a token key with
/// CKR_DEVICE_MEMORY and keeps the store; a restore that cannot store the
/// backup masking key leaves CKR_USER_NOT_LOGGED_IN until a new login, also
/// once writes work again, and keeps the stored key for the next reset; a
/// resiliency directory the
/// process may not open fails the recovery until access returns. Corrupt
/// store records are refused in tests/record_test.c,
/// tests/objstore_file_test.c and object/persist_tests.cpp.
/// tests/RECOVERY.md lists the fault cases and what only hardware can show.

#include <barrier>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <gtest/gtest.h>
#include <sstream>
#include <string>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "utils/aes_helpers.hpp"
#include "utils/deadline.hpp"
#include "utils/ec_helpers.hpp"
#include "utils/host_crypto.hpp"
#include "utils/module.hpp"
#include "utils/private_device.hpp"
#include "utils/reset.hpp"
#include "utils/subprocess.hpp"
#include "utils/surviving_key.hpp"

namespace
{

/// Worker threads of the storm's first process, its resets, and the rounds
/// each thread runs after each reset: fixed, so every run makes the same
/// calls.
constexpr size_t kWorkers = 4;
constexpr size_t kResets = 5;
constexpr size_t kRoundsPerReset = 4;

/// The message every round encrypts and signs: four AES blocks, so a
/// multi-part operation can stop after two.
constexpr size_t kMessageBytes = 4 * kAesBlock;
constexpr size_t kFirstPartBytes = 2 * kAesBlock;

/// The variable naming the directory in which the storm's two processes leave
/// their handshake files.
constexpr const char *kSignalsVar = "TSRA_PKCS11_TEST_SIGNALS";

/// The keys every round of the storm uses, made before the first reset: the
/// shared token key with its CBC ciphertext of the message, and a P-256
/// signing pair with the public key the host verifies against.
struct StormKeys
{
    CK_OBJECT_HANDLE token_key = CK_INVALID_HANDLE;
    std::vector<CK_BYTE> reference;
    CK_OBJECT_HANDLE ec_prv = CK_INVALID_HANDLE;
    host::Pkey ec_pub;
};

/// What `call` returned, for a failure report.
std::string returned(const char *call, CK_RV rv)
{
    std::ostringstream os;
    os << call << " returned " << Ckr{ rv };
    return os.str();
}

/// Find the shared token key and make the round's other keys; ASSERTs.
void make_storm_keys(CK_SESSION_HANDLE s, StormKeys &k)
{
    ASSERT_NO_FATAL_FAILURE(find_shared_key(s, k.token_key));
    CK_BYTE iv[kAesBlock] = {};
    CK_MECHANISM cbc = { CKM_AES_CBC, iv, sizeof(iv) };
    ASSERT_CKR_OK(crypt_oneshot(s, true, &cbc, k.token_key, pattern(kMessageBytes), k.reference));
    ASSERT_FALSE(k.reference.empty());
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(gen_p256(s, &pub, &k.ec_prv));
    std::vector<CK_BYTE> point = ec_point(s, pub);
    ASSERT_FALSE(point.empty());
    k.ec_pub = host::ec_public("P-256", point);
    ASSERT_NE(nullptr, k.ec_pub.get());
}

/// One round on session `s`: generate a session key and round-trip the
/// message with it, encrypt the message with the token key in one shot and in
/// parts, and sign it. Returns "" or the first failure; asserts nothing, so
/// any thread may call it.
std::string storm_round(CK_SESSION_HANDLE s, const StormKeys &k)
{
    const std::vector<CK_BYTE> msg = pattern(kMessageBytes);
    CK_BYTE iv[kAesBlock] = {};
    CK_MECHANISM cbc = { CKM_AES_CBC, iv, sizeof(iv) };
    CK_OBJECT_HANDLE fresh = CK_INVALID_HANDLE;
    CK_RV rv = gen_family_key(s, CKM_AES_CBC, CK_FALSE, CK_TRUE, "storm", &fresh);
    if (rv != CKR_OK)
    {
        return returned("C_GenerateKey", rv);
    }
    std::vector<CK_BYTE> c;
    std::vector<CK_BYTE> back;
    rv = crypt_oneshot(s, true, &cbc, fresh, msg, c);
    CK_RV dec_rv = (rv == CKR_OK) ? crypt_oneshot(s, false, &cbc, fresh, c, back) : rv;
    CK_RV destroy_rv = p11()->C_DestroyObject(s, fresh);
    if ((rv != CKR_OK) || (dec_rv != CKR_OK) || (destroy_rv != CKR_OK))
    {
        return returned("the new key's round trip", (rv != CKR_OK) ? rv : dec_rv) + ", destroy " +
               returned("C_DestroyObject", destroy_rv);
    }
    if (back != msg)
    {
        return "the new key does not decrypt what it encrypted";
    }
    rv = crypt_oneshot(s, true, &cbc, k.token_key, msg, c);
    if (rv != CKR_OK)
    {
        return returned("the token key's encryption", rv);
    }
    if (c != k.reference)
    {
        return "the token key gives another ciphertext";
    }
    rv = crypt_multipart(s, true, &cbc, k.token_key, msg, kAesBlock, c);
    if (rv != CKR_OK)
    {
        return returned("the token key's multi-part encryption", rv);
    }
    if (c != k.reference)
    {
        return "the token key gives another ciphertext in parts";
    }
    std::vector<CK_BYTE> sig;
    rv = sign_oneshot(s, CKM_ECDSA_SHA256, k.ec_prv, msg, sig);
    if (rv != CKR_OK)
    {
        return returned("C_Sign", rv);
    }
    if (!host::ecdsa_verify(k.ec_pub.get(), "SHA256", msg, sig))
    {
        return "the host does not verify the signature";
    }
    return "";
}

/// The token key's CBC encryption of the message in two parts, so that a
/// reset can fall between them: begin() feeds the first part, finish() the
/// rest and the final call. Asserts nothing, so any thread may use it.
class SplitEncryption
{
  public:
    SplitEncryption(CK_SESSION_HANDLE s, const StormKeys &k)
        : s_(s), k_(k), msg_(pattern(kMessageBytes)), out_(kMessageBytes + kAesBlock)
    {
    }

    void begin()
    {
        CK_BYTE iv[kAesBlock] = {};
        CK_MECHANISM cbc = { CKM_AES_CBC, iv, sizeof(iv) };
        rv_ = p11()->C_EncryptInit(s_, &cbc, k_.token_key);
        rv_ = (rv_ == CKR_OK) ? update(0, kFirstPartBytes) : rv_;
    }

    /// "" when the parts give the one-shot ciphertext, else what failed.
    std::string finish()
    {
        rv_ = (rv_ == CKR_OK) ? update(kFirstPartBytes, kMessageBytes - kFirstPartBytes) : rv_;
        if (rv_ == CKR_OK)
        {
            CK_ULONG n = static_cast<CK_ULONG>(out_.size() - done_);
            rv_ = p11()->C_EncryptFinal(s_, out_.data() + done_, &n);
            done_ += n;
        }
        if (rv_ != CKR_OK)
        {
            return returned("the multi-part encryption", rv_);
        }
        out_.resize(done_);
        return (out_ == k_.reference) ? "" : "the parts give another ciphertext";
    }

  private:
    CK_RV update(size_t offset, size_t len)
    {
        CK_ULONG n = static_cast<CK_ULONG>(out_.size() - done_);
        CK_RV rv = p11()->C_EncryptUpdate(
            s_,
            const_cast<CK_BYTE_PTR>(msg_.data()) + offset,
            static_cast<CK_ULONG>(len),
            out_.data() + done_,
            &n
        );
        done_ += n;
        return rv;
    }

    CK_SESSION_HANDLE s_;
    const StormKeys &k_;
    std::vector<CK_BYTE> msg_;
    std::vector<CK_BYTE> out_;
    size_t done_ = 0;
    CK_RV rv_ = CKR_GENERAL_ERROR;
};

/// Create the empty file `name` in `dir`.
bool touch(const std::string &dir, const char *name)
{
    int fd = open((dir + "/" + name).c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, S_IRUSR | S_IWUSR);
    return (fd >= 0) && (close(fd) == 0);
}

/// Wait until `dir` holds the file `name`, at most kHangDeadline; whether it
/// does.
bool wait_for(const std::string &dir, const char *name)
{
    auto until = std::chrono::steady_clock::now() + kHangDeadline;
    while (!std::filesystem::exists(dir + "/" + name))
    {
        if (std::chrono::steady_clock::now() >= until)
        {
            return false;
        }
        std::this_thread::sleep_for(kChildPoll);
    }
    return true;
}

/// The first call of a forked child of `parent`: the kernel SIGKILLs the
/// child when the parent ends, also without unwinding (a deadline kill or a
/// crash), so no child outlives its case. False when the parent is gone.
bool dies_with(pid_t parent)
{
    return (prctl(PR_SET_PDEATHSIG, SIGKILL) == 0) && (getppid() == parent);
}

/// SIGKILL a forked process and reap it when it goes out of scope, so no
/// ASSERT leaves it running.
class Victim
{
  public:
    explicit Victim(pid_t pid) : pid_(pid)
    {
    }
    ~Victim()
    {
        (void)end();
    }
    Victim(const Victim &) = delete;
    Victim &operator=(const Victim &) = delete;

    /// SIGKILL and reap the process; whether SIGKILL ended it.
    bool end()
    {
        if (pid_ <= 0)
        {
            return false;
        }
        int status = 0;
        ::kill(pid_, SIGKILL);
        bool killed = (waitpid(pid_, &status, 0) == pid_) && WIFSIGNALED(status) &&
                      (WTERMSIG(status) == SIGKILL);
        pid_ = -1;
        return killed;
    }

  private:
    pid_t pid_;
};

/// The label of the token key a refused write must not leave behind.
constexpr const char *kRefusedLabel = "refused-write";

/// The SDK's storage key for the backup masking key, a file of the
/// resiliency directory.
constexpr const char *kBackupMaskingKey = "tsra_bmk";

/// How many objects count_label() counts at most: one more than any case
/// expects, so a duplicate shows.
constexpr CK_ULONG kCountUpTo = 2;

/// The number of objects labelled `label` that `s` finds, up to kCountUpTo,
/// or -1 when the search fails.
long count_label(CK_SESSION_HANDLE s, const char *label)
{
    CK_ATTRIBUTE by_label = { CKA_LABEL,
                              const_cast<char *>(label),
                              static_cast<CK_ULONG>(std::strlen(label)) };
    CK_OBJECT_HANDLE found[kCountUpTo];
    CK_ULONG n = 0;
    if ((p11()->C_FindObjectsInit(s, &by_label, 1) != CKR_OK) ||
        (p11()->C_FindObjects(s, found, kCountUpTo, &n) != CKR_OK) ||
        (p11()->C_FindObjectsFinal(s) != CKR_OK))
    {
        return -1;
    }
    return static_cast<long>(n);
}

/// The temp files (".tmp") anywhere below `dir`.
size_t temp_files(const std::string &dir)
{
    size_t n = 0;
    std::error_code ec;
    for (const auto &e : std::filesystem::recursive_directory_iterator(dir, ec))
    {
        n += (e.path().extension() == ".tmp");
    }
    return n;
}

} // namespace

class reset_storm : public ::testing::Test
{
};

class reset_storm_child : public PublicSession
{
};

TEST_F(reset_storm_child, works_beside_the_resets)
{
    SUBPROCESS_ONLY();
    const char *signals = std::getenv(kSignalsVar);
    ASSERT_NE(nullptr, signals);
    ASSERT_CKR_OK(login_user(s_));
    StormKeys keys;
    ASSERT_NO_FATAL_FAILURE(make_storm_keys(s_, keys));
    ASSERT_TRUE(touch(signals, "ready"));
    size_t rounds = 0;
    std::vector<std::string> failures;
    auto until = std::chrono::steady_clock::now() + kHangDeadline;
    while (!std::filesystem::exists(std::string(signals) + "/done") &&
           (std::chrono::steady_clock::now() < until))
    {
        std::string failure = storm_round(s_, keys);
        if (!failure.empty())
        {
            failures.push_back("round " + std::to_string(rounds) + ": " + failure);
        }
        rounds++;
    }
    SubprocessModule::report("rounds", std::to_string(rounds));
    SubprocessModule::report("failures", std::to_string(failures.size()));
    for (const std::string &f : failures)
    {
        ADD_FAILURE() << f;
    }
}

TEST_F(reset_storm_child, works_through_resets)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    std::string c0;
    ASSERT_NO_FATAL_FAILURE(make_shared_key(s_, c0));
    StormKeys keys;
    ASSERT_NO_FATAL_FAILURE(make_storm_keys(s_, keys));
    std::vector<CK_SESSION_HANDLE> sessions(kWorkers, CK_INVALID_HANDLE);
    for (CK_SESSION_HANDLE &s : sessions)
    {
        ASSERT_CKR_OK(p11()->C_OpenSession(kSlot, CKF_SERIAL_SESSION, nullptr, nullptr, &s));
    }

    std::string signals =
        (std::filesystem::temp_directory_path() / "tsra-pkcs11-storm.XXXXXX").string();
    ASSERT_NE(nullptr, mkdtemp(signals.data()));
    SubprocessModule::Result other;
    std::thread second([&] {
        other = SubprocessModule::run(
            "reset_storm_child.works_beside_the_resets",
            { std::string(kSignalsVar) + "=" + signals }
        );
    });
    bool ready = wait_for(signals, "ready");

    std::vector<std::string> reset_errors(kResets);
    std::vector<std::vector<std::string>> failures(kWorkers);
    std::barrier sync(static_cast<std::ptrdiff_t>(kWorkers + 1));
    if (ready)
    {
        run_threads(kWorkers + 1, [&](size_t t) {
            for (size_t r = 0; r < kResets; r++)
            {
                if (t == kWorkers)
                {
                    sync.arrive_and_wait(); /* every worker is inside its operation */
                    reset_errors[r] = try_reset_partition();
                    sync.arrive_and_wait();
                    continue;
                }
                SplitEncryption split(sessions[t], keys);
                split.begin();
                sync.arrive_and_wait();
                sync.arrive_and_wait(); /* the partition was reset */
                std::string failure = split.finish();
                if (!failure.empty())
                {
                    failures[t].push_back("reset " + std::to_string(r) + ": " + failure);
                }
                for (size_t i = 0; i < kRoundsPerReset; i++)
                {
                    failure = storm_round(sessions[t], keys);
                    if (!failure.empty())
                    {
                        failures[t].push_back(
                            "reset " + std::to_string(r) + ", round " + std::to_string(i) + ": " +
                            failure
                        );
                    }
                }
            }
        });
    }
    bool done = touch(signals, "done");
    second.join();
    std::error_code ec;
    std::filesystem::remove_all(signals, ec); // a leftover is only clutter

    ASSERT_TRUE(ready) << "the second process logged in";
    EXPECT_TRUE(done) << "the second process was told to stop";
    for (size_t r = 0; r < kResets; r++)
    {
        EXPECT_EQ("", reset_errors[r]) << "reset " << r << " reset the partition";
    }
    for (size_t t = 0; t < kWorkers; t++)
    {
        SCOPED_TRACE("thread " + std::to_string(t));
        for (const std::string &f : failures[t])
        {
            ADD_FAILURE() << f;
        }
        EXPECT_CKR_OK(p11()->C_CloseSession(sessions[t]));
    }
    EXPECT_EQ(0, other.exit_code) << "the second process worked through the resets";
    EXPECT_EQ("1", other.values["ran"]) << "the second process ran";
    EXPECT_EQ("0", other.values["failures"]) << "every call of the second process returned CKR_OK";
    ASSERT_FALSE(other.values["rounds"].empty());
    EXPECT_GT(std::stoul(other.values["rounds"]), 0u) << "it worked while the resets ran";
    std::string c1;
    ASSERT_NO_FATAL_FAILURE(shared_key_ciphertext(s_, c1));
    EXPECT_EQ(c0, c1) << "the token key is the same key after every reset";
}

TEST_F(reset_storm, workers_of_two_processes_keep_working_through_resets)
{
    RUN_ON_PRIVATE_DEVICE("reset_storm_child.works_through_resets");
}

class kill : public ::testing::Test
{
};

class kill_child : public PublicSession
{
};

TEST_F(kill_child, a_killed_lock_holder_does_not_block_recovery)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(gen_family_key(s_, CKM_AES_CBC, CK_FALSE, CK_TRUE, "kill-lock", &key));
    SurvivingKey k(s_, key, CKM_AES_CBC);
    ASSERT_NO_FATAL_FAILURE(k.record());
    const char *dir = std::getenv("TSRA_PKCS11_RESILIENCY_DIR");
    ASSERT_NE(nullptr, dir);
    const std::string lock = std::string(dir) + "/.lock";

    int fds[2];
    ASSERT_EQ(0, pipe(fds));
    pid_t parent = getpid();
    pid_t pid = fork();
    if (pid == 0)
    {
        close(fds[0]);
        int fd = open(lock.c_str(), O_RDWR | O_CLOEXEC);
        char held = 1;
        if (!dies_with(parent) || (fd < 0) || (flock(fd, LOCK_EX) != 0) ||
            (write(fds[1], &held, 1) != 1))
        {
            _exit(EXIT_FAILURE);
        }
        for (;;)
        {
            pause(); /* holds the lock until SIGKILL */
        }
    }
    close(fds[1]);
    Victim holder(pid);
    char held = 0;
    ssize_t n = read(fds[0], &held, 1);
    close(fds[0]);
    ASSERT_EQ(1, n) << "the other process took the lock";
    int probe = open(lock.c_str(), O_RDWR | O_CLOEXEC);
    ASSERT_GE(probe, 0);
    int busy = flock(probe, LOCK_EX | LOCK_NB);
    int busy_errno = errno;
    close(probe);
    ASSERT_NE(0, busy) << "the other process holds the lock";
    ASSERT_EQ(EWOULDBLOCK, busy_errno) << "and nothing else failed";

    ASSERT_NO_FATAL_FAILURE(reset_partition());
    CK_RV rv = CKR_GENERAL_ERROR;
    std::vector<CK_BYTE> c;
    std::thread call([&] {
        CK_BYTE iv[kAesBlock] = {};
        CK_MECHANISM cbc = { CKM_AES_CBC, iv, sizeof(iv) };
        rv = crypt_oneshot(s_, true, &cbc, key, pattern(kMessageBytes), c);
    });
    auto until = std::chrono::steady_clock::now() + kHangDeadline;
    while ((flock_waiters(lock) == 0) && (std::chrono::steady_clock::now() < until))
    {
        std::this_thread::sleep_for(kChildPoll);
    }
    bool waited = (flock_waiters(lock) > 0);
    bool killed = holder.end();
    call.join();
    EXPECT_TRUE(waited) << "the recovery waited for the lock";
    EXPECT_TRUE(killed) << "SIGKILL ended the lock holder";
    EXPECT_CKR_OK(rv) << "the kernel dropped the killed process's lock, and the recovery ran";
    ASSERT_NO_FATAL_FAILURE(k.check("a reset whose lock holder was killed"));
}

TEST_F(kill, a_killed_lock_holder_does_not_block_recovery)
{
    RUN_ON_PRIVATE_DEVICE("kill_child.a_killed_lock_holder_does_not_block_recovery");
}

TEST_F(kill_child, a_process_killed_mid_operation_leaves_the_others_working)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    std::string c0;
    ASSERT_NO_FATAL_FAILURE(make_shared_key(s_, c0));

    int fds[2];
    ASSERT_EQ(0, pipe(fds));
    pid_t parent = getpid();
    pid_t pid = fork();
    if (pid == 0)
    {
        /* The child starts with the module uninitialised; no gtest assertion
         * runs here, a failure ends it before the handshake. */
        if (!dies_with(parent))
        {
            _exit(EXIT_FAILURE);
        }
        close(fds[0]);
        CK_SESSION_HANDLE s = CK_INVALID_HANDLE;
        CK_SESSION_HANDLE other = CK_INVALID_HANDLE;
        CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
        CK_ULONG found = 0;
        CK_ATTRIBUTE by_label = { CKA_LABEL,
                                  const_cast<char *>(kSharedKeyLabel),
                                  static_cast<CK_ULONG>(std::strlen(kSharedKeyLabel)) };
        CK_BYTE iv[kAesBlock] = {};
        CK_MECHANISM cbc = { CKM_AES_CBC, iv, sizeof(iv) };
        const std::vector<CK_BYTE> msg = pattern(kMessageBytes);
        std::vector<CK_BYTE> out(kMessageBytes);
        std::vector<CK_BYTE> c;
        CK_ULONG n = kFirstPartBytes;
        bool ok =
            (p11()->C_Initialize(nullptr) == CKR_OK) &&
            (p11()->C_OpenSession(kSlot, CKF_SERIAL_SESSION, nullptr, nullptr, &s) == CKR_OK) &&
            (p11()->C_OpenSession(kSlot, CKF_SERIAL_SESSION, nullptr, nullptr, &other) == CKR_OK) &&
            (login_user(s) == CKR_OK) && (p11()->C_FindObjectsInit(s, &by_label, 1) == CKR_OK) &&
            (p11()->C_FindObjects(s, &key, 1, &found) == CKR_OK) && (found == 1) &&
            (p11()->C_FindObjectsFinal(s) == CKR_OK) &&
            (p11()->C_EncryptInit(s, &cbc, key) == CKR_OK) &&
            (p11()->C_EncryptUpdate(
                 s,
                 const_cast<CK_BYTE_PTR>(msg.data()),
                 kFirstPartBytes,
                 out.data(),
                 &n
             ) == CKR_OK) &&
            (crypt_oneshot(other, true, &cbc, key, msg, c) == CKR_OK);
        char working = 1;
        if (!ok || (write(fds[1], &working, 1) != 1))
        {
            _exit(EXIT_FAILURE);
        }
        for (;;)
        {
            (void)crypt_oneshot(other, true, &cbc, key, msg, c); /* until SIGKILL */
        }
    }
    close(fds[1]);
    Victim worker(pid);
    char working = 0;
    ssize_t n = read(fds[0], &working, 1);
    close(fds[0]);
    ASSERT_EQ(1, n) << "the other process logged in, started a multi-part encryption and encrypted";
    EXPECT_TRUE(worker.end()) << "SIGKILL ended it while it encrypted";

    std::string c1;
    ASSERT_NO_FATAL_FAILURE(shared_key_ciphertext(s_, c1)) << "this process works on";
    EXPECT_EQ(c0, c1);
    ASSERT_CKR_OK(p11()->C_Logout(s_));
    ASSERT_CKR_OK(login_user(s_)) << "and logs in again";
    ASSERT_NO_FATAL_FAILURE(shared_key_ciphertext(s_, c1));
    EXPECT_EQ(c0, c1);
    SubprocessModule::Result next = SubprocessModule::run("reset_child.logs_in_and_encrypts", {});
    EXPECT_EQ(0, next.exit_code) << "its output is above";
    EXPECT_EQ(std::to_string(CKR_OK), next.values["login"]) << "a new process logs in";
    EXPECT_EQ(c0, next.values["c"]) << "and uses the token key";
}

TEST_F(kill, a_process_killed_mid_operation_leaves_the_others_working)
{
    RUN_ON_PRIVATE_DEVICE("kill_child.a_process_killed_mid_operation_leaves_the_others_working");
}

class store_fault : public ::testing::Test
{
};

/// Undoes the faults a case set, also after a failed ASSERT.
class store_fault_child : public PublicSession
{
  protected:
    void TearDown() override
    {
        lift_limit();
        open_dir();
        PublicSession::TearDown();
    }

    /// From here on a write to a file fails with EFBIG, as on a full disk:
    /// the suite cannot fill a file system. Nothing may print until
    /// lift_limit(), in case the output goes to a file.
    void limit_files()
    {
        ASSERT_EQ(0, getrlimit(RLIMIT_FSIZE, &saved_));
        ASSERT_NE(SIG_ERR, std::signal(SIGXFSZ, SIG_IGN)) << "EFBIG, not the signal";
        struct rlimit none = { 0, saved_.rlim_max };
        ASSERT_EQ(0, setrlimit(RLIMIT_FSIZE, &none));
        limited_ = true;
    }

    void lift_limit()
    {
        if (limited_)
        {
            (void)setrlimit(RLIMIT_FSIZE, &saved_); /* raising up to the saved value is allowed */
            limited_ = false;
        }
    }

    /// Take every permission off `dir` until open_dir() or TearDown.
    void close_dir(const std::string &dir)
    {
        ASSERT_EQ(0, chmod(dir.c_str(), 0));
        closed_dir_ = dir;
    }

    void open_dir()
    {
        if (!closed_dir_.empty())
        {
            EXPECT_EQ(0, chmod(closed_dir_.c_str(), S_IRWXU));
            closed_dir_.clear();
        }
    }

  private:
    struct rlimit saved_ = {};
    bool limited_ = false;
    std::string closed_dir_;
};

TEST_F(store_fault_child, a_failed_store_write_is_device_memory_and_keeps_the_store)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    std::string c0;
    ASSERT_NO_FATAL_FAILURE(make_shared_key(s_, c0)) << "a token key while the store writes";
    SubprocessModule::report("c", c0);
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    ASSERT_NO_FATAL_FAILURE(limit_files());
    CK_RV rv = gen_family_key(s_, CKM_AES_CBC, CK_TRUE, CK_TRUE, kRefusedLabel, &key);
    lift_limit();
    EXPECT_CKR(CKR_DEVICE_MEMORY, rv)
        << "the store counts a file size limit as a full token, as ENOSPC and EDQUOT";
    EXPECT_EQ(CK_INVALID_HANDLE, key);
    EXPECT_EQ(0, count_label(s_, kRefusedLabel)) << "the refused key is not stored";
    const char *store = std::getenv("TSRA_PKCS11_STORE_DIR");
    ASSERT_NE(nullptr, store);
    ASSERT_TRUE(std::filesystem::is_directory(store));
    EXPECT_EQ(0u, temp_files(store)) << "the failed write left no temp file";
    std::string c1;
    ASSERT_NO_FATAL_FAILURE(shared_key_ciphertext(s_, c1));
    EXPECT_EQ(c0, c1) << "the stored key works on";
    EXPECT_CKR_OK(gen_family_key(s_, CKM_AES_CBC, CK_TRUE, CK_TRUE, kRefusedLabel, &key))
        << "once writes work again, so does the token key";
    EXPECT_EQ(1, count_label(s_, kRefusedLabel));
}

TEST_F(store_fault, a_failed_store_write_is_device_memory_and_keeps_the_store)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    std::string c0 =
        dev.run("store_fault_child.a_failed_store_write_is_device_memory_and_keeps_the_store")
            .values["c"];
    ASSERT_FALSE(c0.empty());
    SubprocessModule::Result next = dev.run("reset_child.logs_in_and_encrypts");
    EXPECT_EQ(std::to_string(CKR_OK), next.values["login"]) << "a new process logs in";
    EXPECT_EQ(c0, next.values["c"]) << "and reads the store as it was";
}

TEST_F(store_fault_child, a_restore_that_cannot_write_needs_a_new_login)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    std::string c0;
    ASSERT_NO_FATAL_FAILURE(make_shared_key(s_, c0));
    SubprocessModule::report("c", c0);
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    ASSERT_NO_FATAL_FAILURE(find_shared_key(s_, key));
    const char *dir = std::getenv("TSRA_PKCS11_RESILIENCY_DIR");
    ASSERT_NE(nullptr, dir);
    std::vector<unsigned char> bmk = read_file(dir, kBackupMaskingKey);
    ASSERT_FALSE(bmk.empty());

    ASSERT_NO_FATAL_FAILURE(reset_partition());
    CK_BYTE iv[kAesBlock] = {};
    CK_MECHANISM cbc = { CKM_AES_CBC, iv, sizeof(iv) };
    std::vector<CK_BYTE> c;
    ASSERT_NO_FATAL_FAILURE(limit_files());
    auto start = std::chrono::steady_clock::now();
    CK_RV rv = crypt_oneshot(s_, true, &cbc, key, pattern(kMessageBytes), c);
    auto took = std::chrono::steady_clock::now() - start;
    lift_limit();
    // The restore provisions the partition and then cannot store the new
    // backup masking key, so it fails; the SDK's next attempts find the
    // partition provisioned, finish without advancing the restore epoch, and
    // this device session is never renegotiated.
    EXPECT_CKR(CKR_USER_NOT_LOGGED_IN, rv) << "the device session could not be renegotiated (-29)";
    EXPECT_GE(took, kRetriesAtLeast) << "after the SDK's retries";
    EXPECT_EQ(bmk, read_file(dir, kBackupMaskingKey)) << "the stored backup masking key is kept";
    rv = crypt_oneshot(s_, true, &cbc, key, pattern(kMessageBytes), c);
    EXPECT_CKR(CKR_USER_NOT_LOGGED_IN, rv)
        << "writes work again, and the device session still is not renegotiated";

    // What the failure leaves of the login is pinned in reset_tests.cpp. The
    // logout's result does not matter: the login below opens a new device
    // session either way.
    (void)p11()->C_Logout(s_);
    ASSERT_CKR_OK(login_user(s_)) << "a new login opens a device session of its own";
    std::string c1;
    ASSERT_NO_FATAL_FAILURE(shared_key_ciphertext(s_, c1));
    EXPECT_EQ(c0, c1) << "with the same token key";
}

TEST_F(store_fault, a_restore_that_cannot_write_needs_a_new_login)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    std::string c0 = dev.run(
                            "store_fault_child.a_restore_that_cannot_write_needs_a_new_login",
                            {},
                            kRecoveryDeadline
    )
                         .values["c"];
    ASSERT_FALSE(c0.empty());
    dev.run("reset_child.resets_the_partition");
    SubprocessModule::Result next = dev.run("reset_child.logs_in_and_encrypts");
    EXPECT_EQ(std::to_string(CKR_OK), next.values["login"])
        << "the next reset is restored with the backup masking key that was kept";
    EXPECT_EQ(c0, next.values["c"]);
}

TEST_F(store_fault_child, an_inaccessible_resiliency_dir_fails_recovery_until_access_returns)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(gen_family_key(s_, CKM_AES_CBC, CK_FALSE, CK_TRUE, "no-access", &key));
    SurvivingKey k(s_, key, CKM_AES_CBC);
    ASSERT_NO_FATAL_FAILURE(k.record());
    const char *dir = std::getenv("TSRA_PKCS11_RESILIENCY_DIR");
    ASSERT_NE(nullptr, dir);

    ASSERT_NO_FATAL_FAILURE(close_dir(dir));
    ASSERT_NO_FATAL_FAILURE(reset_partition());
    CK_BYTE iv[kAesBlock] = {};
    CK_MECHANISM cbc = { CKM_AES_CBC, iv, sizeof(iv) };
    std::vector<CK_BYTE> c;
    auto start = std::chrono::steady_clock::now();
    CK_RV rv = crypt_oneshot(s_, true, &cbc, key, pattern(kMessageBytes), c);
    auto took = std::chrono::steady_clock::now() - start;
    // The restore cannot open the directory's lock file, so it fails before
    // it sends anything to the device, and nothing is lost.
    EXPECT_CKR(CKR_USER_NOT_LOGGED_IN, rv) << "the device session could not be renegotiated (-29)";
    EXPECT_GE(took, kRetriesAtLeast) << "after the SDK's retries";

    ASSERT_NO_FATAL_FAILURE(open_dir());
    ASSERT_NO_FATAL_FAILURE(k.check("access to the directory returned")) << "the caller retries";
}

TEST_F(store_fault, an_inaccessible_resiliency_dir_fails_recovery_until_access_returns)
{
    if (geteuid() == 0)
    {
        GTEST_SKIP() << "root opens a directory whatever its mode";
    }
    RUN_ON_PRIVATE_DEVICE(
        "store_fault_child.an_inaccessible_resiliency_dir_fails_recovery_until_access_returns",
        {},
        kRecoveryDeadline
    );
}
