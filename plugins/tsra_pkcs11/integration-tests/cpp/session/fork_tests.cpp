// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/// @file fork_tests.cpp
///
/// A forked child starts fresh. The module is uninitialised in the child, so
/// nothing the child calls reaches the parent's device session: a child that
/// finalises the module or closes the parent's session gets
/// CKR_CRYPTOKI_NOT_INITIALIZED, and the parent keeps encrypting. The child's
/// own C_Initialize and C_Login open a partition handle and a device session
/// of its own, and on the file store the child finds and uses the parent's
/// token key. The child's C_Initialize wipes and frees the module state it
/// inherited without a device call: with a large session object of the
/// parent's and an operation of each kind in progress, the child's heap
/// shrinks by the object, and the parent's operations go on. A fork after the module is unloaded
/// runs no handler of it. A child forked while the module's first C_Initialize registers the fork
/// handlers does not register them twice, so its own fork does not hang; the
/// case forks from inside that registration through glibc's
/// __register_atfork, as no other thread can be made to fork there.
/// children_forked_beside_a_busy_thread_start_fresh shows that children
/// forked while another thread keeps calling into the module start fresh and
/// leave that thread working; it cannot prove that the prepare handler makes
/// fork() wait, because no case can force a fork to land while the other
/// thread holds the module lock. The children are raw fork() children
/// (utils/deadline.hpp), so no gtest teardown and no leak check runs in them.

#include <atomic>
#include <dlfcn.h>
#include <gtest/gtest.h>
#include <malloc.h>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "utils/aes_helpers.hpp"
#include "utils/deadline.hpp"
#include "utils/ec_helpers.hpp"
#include "utils/module.hpp"
#include "utils/store_dir.hpp"
#include "utils/subprocess.hpp"

namespace
{

/// Forks while another thread loops in the module: a few, since each child
/// logs in and so opens a device session of its own.
constexpr size_t kForks = 8;

/// The message every case encrypts.
const std::vector<CK_BYTE> kMessage = pattern(4 * kAesBlock);

/// Encrypt kMessage under `key` with AES-CBC and a zero IV.
CK_RV encrypt(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE key, std::vector<CK_BYTE> &out)
{
    CK_BYTE iv[kAesBlock] = {};
    CK_MECHANISM cbc = { CKM_AES_CBC, iv, sizeof(iv) };
    return crypt_oneshot(s, true, &cbc, key, kMessage, out);
}

/// A child's report of `call` when it returned `got` instead of `want`, and
/// "" when it returned `want`.
std::string check(const char *call, CK_RV want, CK_RV got)
{
    if (got == want)
    {
        return "";
    }
    std::ostringstream text;
    text << call << " returned " << Ckr{ got } << ", not " << Ckr{ want };
    return text.str();
}

/// The child that starts fresh: initialise, open a session, log in, make a
/// key, encrypt and finalise. "" when every step works, else the first that
/// did not.
std::string fresh_child()
{
    std::string bad = check("C_Initialize", CKR_OK, p11()->C_Initialize(nullptr));
    CK_SESSION_HANDLE s = CK_INVALID_HANDLE;
    if (bad.empty())
    {
        bad = check(
            "C_OpenSession",
            CKR_OK,
            p11()->C_OpenSession(kSlot, CKF_SERIAL_SESSION | CKF_RW_SESSION, nullptr, nullptr, &s)
        );
    }
    if (bad.empty())
    {
        bad = check("C_Login", CKR_OK, login_user(s));
    }
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    if (bad.empty())
    {
        bad = check(
            "C_GenerateKey",
            CKR_OK,
            gen_family_key(s, CKM_AES_CBC, CK_FALSE, CK_TRUE, "fork-child", &key)
        );
    }
    std::vector<CK_BYTE> ct;
    if (bad.empty())
    {
        bad = check("C_Encrypt", CKR_OK, encrypt(s, key, ct));
    }
    if (bad.empty() && (ct.size() != kMessage.size()))
    {
        bad = "C_Encrypt returned " + std::to_string(ct.size()) + " bytes";
    }
    if (bad.empty())
    {
        bad = check("C_Finalize", CKR_OK, p11()->C_Finalize(nullptr));
    }
    return bad;
}

} // namespace

/// A logged-in session with a private session key and its ciphertext of
/// kMessage, taken before any fork.
class fork : public UserSession
{
  protected:
    void SetUp() override
    {
        UserSession::SetUp();
        if (HasFatalFailure())
        {
            return;
        }
        ASSERT_CKR_OK(gen_family_key(s_, CKM_AES_CBC, CK_FALSE, CK_TRUE, "fork-parent", &key_));
        ASSERT_CKR_OK(encrypt(s_, key_, reference_));
        ASSERT_FALSE(reference_.empty());
    }

    /// The parent's device session still serves its key, with the same result.
    void expect_parent_encrypts(const char *after)
    {
        std::vector<CK_BYTE> ct;
        EXPECT_CKR_OK(encrypt(s_, key_, ct)) << after;
        EXPECT_EQ(reference_, ct) << after;
    }

    CK_OBJECT_HANDLE key_ = CK_INVALID_HANDLE;
    std::vector<CK_BYTE> reference_;
};

TEST_F(fork, child_initializes_logs_in_and_encrypts)
{
    EXPECT_EQ("", run_in_child(fresh_child))
        << "a forked child initialises the module afresh and gets a device session of its own";
    expect_parent_encrypts("after a child that logged in and finalised");
}

TEST_F(fork, child_finalize_leaves_the_parent_session)
{
    EXPECT_EQ(
        "",
        run_in_child([] {
            return check("C_Finalize", CKR_CRYPTOKI_NOT_INITIALIZED, p11()->C_Finalize(nullptr));
        })
    ) << "the inherited module is not initialised in the child";
    expect_parent_encrypts("a child's C_Finalize must not close the parent's device session");
}

TEST_F(fork, child_close_session_leaves_the_parent_session)
{
    CK_SESSION_HANDLE inherited = s_;
    EXPECT_EQ("", run_in_child([inherited] {
                  return check(
                      "C_CloseSession",
                      CKR_CRYPTOKI_NOT_INITIALIZED,
                      p11()->C_CloseSession(inherited)
                  );
              }))
        << "the parent's sessions are not the child's";
    expect_parent_encrypts("a child closing the parent's last session must not log it out");
}

TEST_F(fork, child_starts_uninitialized)
{
    CK_ULONG n = 0;
    ASSERT_CKR_OK(p11()->C_GetSlotList(CK_TRUE, nullptr, &n)) << "the parent is initialised";
    CK_SESSION_HANDLE inherited = s_;
    std::string bad = run_in_child([inherited] {
        CK_FUNCTION_LIST_PTR list = nullptr;
        std::string b = check("C_GetFunctionList", CKR_OK, p11()->C_GetFunctionList(&list));
        CK_ULONG count = 0;
        if (b.empty())
        {
            b = check(
                "C_GetSlotList",
                CKR_CRYPTOKI_NOT_INITIALIZED,
                p11()->C_GetSlotList(CK_TRUE, nullptr, &count)
            );
        }
        CK_SESSION_INFO info = {};
        if (b.empty())
        {
            b = check(
                "C_GetSessionInfo",
                CKR_CRYPTOKI_NOT_INITIALIZED,
                p11()->C_GetSessionInfo(inherited, &info)
            );
        }
        if (b.empty())
        {
            b = check("C_Finalize", CKR_CRYPTOKI_NOT_INITIALIZED, p11()->C_Finalize(nullptr));
        }
        return b;
    });
    EXPECT_EQ("", bad)
        << "only C_Initialize and the function-list queries work before C_Initialize";
    expect_parent_encrypts("after a child that only asked");
}

namespace
{

/// A session object this large stands out of what a C_Initialize allocates.
constexpr size_t kBigObject = 768 * 1024;

/// The bytes the process has allocated and not freed: under ASan its count,
/// since glibc does not see ASan's allocator, else glibc's, mmapped chunks
/// included.
size_t heap_in_use()
{
    using count_fn = size_t (*)();
    auto asan =
        reinterpret_cast<count_fn>(dlsym(RTLD_DEFAULT, "__sanitizer_get_current_allocated_bytes"));
    if (asan != nullptr)
    {
        return asan();
    }
    struct mallinfo2 m = mallinfo2();
    return m.uordblks + m.hblkhd;
}

} // namespace

TEST_F(fork, child_initialize_frees_what_the_parent_left)
{
    CK_OBJECT_HANDLE big = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(create_data(s_, CK_FALSE, CK_TRUE, "fork-big", &big, std::string(kBigObject, 'x'))
    );
    // An operation of each kind in progress, so the child releases each.
    std::vector<CK_SESSION_HANDLE> op(4, CK_INVALID_HANDLE);
    for (CK_SESSION_HANDLE &s : op)
    {
        ASSERT_CKR_OK(
            p11()->C_OpenSession(kSlot, CKF_SERIAL_SESSION | CKF_RW_SESSION, nullptr, nullptr, &s)
        );
    }
    std::vector<CK_BYTE> part = pattern(4096);
    std::vector<CK_BYTE> out(part.size() + kAesBlock);
    CK_ULONG out_len = static_cast<CK_ULONG>(out.size());

    CK_OBJECT_HANDLE gcm = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(gen_gcm_key(op[0], "fork-gcm", &gcm));
    CK_BYTE gcm_iv[12] = {};
    CK_GCM_PARAMS gcm_params = {};
    gcm_params.pIv = gcm_iv;
    gcm_params.ulIvLen = sizeof(gcm_iv);
    gcm_params.ulIvBits = 8 * sizeof(gcm_iv);
    gcm_params.ulTagBits = 128;
    CK_MECHANISM gcm_mech = { CKM_AES_GCM, &gcm_params, sizeof(gcm_params) };
    ASSERT_CKR_OK(p11()->C_EncryptInit(op[0], &gcm_mech, gcm));
    ASSERT_CKR_OK(p11()->C_EncryptUpdate(op[0], part.data(), part.size(), out.data(), &out_len))
        << "GCM buffers the part";

    CK_BYTE cbc_iv[kAesBlock] = {};
    CK_MECHANISM cbc = { CKM_AES_CBC, cbc_iv, sizeof(cbc_iv) };
    ASSERT_CKR_OK(p11()->C_EncryptInit(op[1], &cbc, key_));
    out_len = static_cast<CK_ULONG>(out.size());
    ASSERT_CKR_OK(p11()->C_EncryptUpdate(op[1], part.data(), part.size(), out.data(), &out_len))
        << "CBC opens the SDK's stream";

    CK_MECHANISM sha = { CKM_SHA256, nullptr, 0 };
    ASSERT_CKR_OK(p11()->C_DigestInit(op[2], &sha));
    ASSERT_CKR_OK(p11()->C_DigestUpdate(op[2], part.data(), part.size()));

    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE prv = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(gen_p256(op[3], &pub, &prv));
    CK_MECHANISM ecdsa = { CKM_ECDSA_SHA256, nullptr, 0 };
    ASSERT_CKR_OK(p11()->C_SignInit(op[3], &ecdsa, prv));
    ASSERT_CKR_OK(p11()->C_SignUpdate(op[3], part.data(), part.size()));

    ASSERT_CKR_OK(p11()->C_FindObjectsInit(s_, nullptr, 0));

    std::string bad = run_in_child([] {
        long long before = static_cast<long long>(heap_in_use());
        std::string b = check("C_Initialize", CKR_OK, p11()->C_Initialize(nullptr));
        long long freed = before - static_cast<long long>(heap_in_use());
        if (b.empty() && (freed < static_cast<long long>(kBigObject) / 2))
        {
            b = "C_Initialize freed " + std::to_string(freed) + " bytes, not the parent's " +
                std::to_string(kBigObject) + "-byte object";
        }
        if (b.empty())
        {
            b = check("C_Finalize", CKR_OK, p11()->C_Finalize(nullptr));
        }
        return b;
    });
    EXPECT_EQ("", bad) << "the child's C_Initialize wipes and frees what it inherited";

    out_len = static_cast<CK_ULONG>(out.size());
    EXPECT_CKR_OK(p11()->C_EncryptFinal(op[0], out.data(), &out_len))
        << "the parent's GCM operation goes on";
    EXPECT_EQ(part.size() + 16, out_len) << "the whole ciphertext and the tag";
    std::vector<CK_BYTE> digest(32);
    CK_ULONG digest_len = static_cast<CK_ULONG>(digest.size());
    EXPECT_CKR_OK(p11()->C_DigestFinal(op[2], digest.data(), &digest_len));
    std::vector<CK_BYTE> sig(64);
    CK_ULONG sig_len = static_cast<CK_ULONG>(sig.size());
    EXPECT_CKR_OK(p11()->C_SignFinal(op[3], sig.data(), &sig_len))
        << "the parent's signing stream goes on";
    EXPECT_CKR_OK(p11()->C_FindObjectsFinal(s_));
    for (CK_SESSION_HANDLE s : op)
    {
        EXPECT_CKR_OK(p11()->C_CloseSession(s));
    }
    expect_parent_encrypts("after a child that released what it inherited");
}

TEST_F(fork, children_forked_beside_a_busy_thread_start_fresh)
{
    CK_SESSION_HANDLE looping = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(p11()->C_OpenSession(kSlot, CKF_SERIAL_SESSION, nullptr, nullptr, &looping));
    std::atomic<bool> forked{ false };
    std::atomic<size_t> calls{ 0 };
    std::vector<CK_RV> loop_rvs;
    std::vector<std::string> children;
    // Twice the hang deadline: a child that hangs is killed only after one.
    const std::chrono::seconds threads_deadline = 2 * kHangDeadline;
    run_threads(
        2,
        [&](size_t t) {
            if (t == 0)
            {
                while (!forked)
                {
                    std::vector<CK_BYTE> ct;
                    CK_RV rv = encrypt(looping, key_, ct);
                    loop_rvs.push_back(
                        ((rv == CKR_OK) && (ct != reference_)) ? CKR_GENERAL_ERROR : rv
                    );
                    calls++;
                }
                return;
            }
            while (calls == 0)
            {
                std::this_thread::yield(); /* fork only while the loop is under way */
            }
            // A child that inherits a held module lock hangs until it is killed:
            // stop at the first child that fails, so the case waits that out once.
            do
            {
                children.push_back(run_in_child(fresh_child));
            } while ((children.size() < kForks) && children.back().empty());
            forked = true;
        },
        threads_deadline
    );

    ASSERT_FALSE(children.empty());
    for (size_t i = 0; i < children.size(); i++)
    {
        EXPECT_EQ("", children[i])
            << "child " << i << " started fresh while a thread was inside the module";
    }
    EXPECT_EQ(kForks, children.size()) << "every fork ran";
    ASSERT_FALSE(loop_rvs.empty());
    bool loop_ok = true; /* its first failing call only */
    for (size_t i = 0; (i < loop_rvs.size()) && loop_ok; i++)
    {
        loop_ok = (loop_rvs[i] == CKR_OK);
        EXPECT_CKR_OK(loop_rvs[i]) << "call " << i << " of the looping thread, across the forks";
    }
    EXPECT_CKR_OK(p11()->C_CloseSession(looping));
}

/// The parent's token key on a file store of its own.
class fork_persist : public StoreDirFixture
{
};

TEST_F(fork_persist, child_uses_the_parents_token_key)
{
    static const char kLabel[] = "fork-persist";
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(gen_family_key(s_, CKM_AES_CBC, CK_TRUE, CK_TRUE, kLabel, &key));
    std::vector<CK_BYTE> reference;
    ASSERT_CKR_OK(encrypt(s_, key, reference));
    ASSERT_FALSE(reference.empty());

    std::string bad = run_in_child([&reference] {
        std::string b = check("C_Initialize", CKR_OK, p11()->C_Initialize(nullptr));
        CK_SESSION_HANDLE s = CK_INVALID_HANDLE;
        if (b.empty())
        {
            b = check(
                "C_OpenSession",
                CKR_OK,
                p11()->C_OpenSession(kSlot, CKF_SERIAL_SESSION, nullptr, nullptr, &s)
            );
        }
        if (b.empty())
        {
            b = check("C_Login", CKR_OK, login_user(s));
        }
        CK_ATTRIBUTE by_label = { CKA_LABEL, const_cast<char *>(kLabel), sizeof(kLabel) - 1 };
        CK_OBJECT_HANDLE found[2] = {};
        CK_ULONG n = 0;
        if (b.empty())
        {
            b = check("C_FindObjectsInit", CKR_OK, p11()->C_FindObjectsInit(s, &by_label, 1));
        }
        if (b.empty())
        {
            b = check("C_FindObjects", CKR_OK, p11()->C_FindObjects(s, found, 2, &n));
        }
        if (b.empty())
        {
            b = check("C_FindObjectsFinal", CKR_OK, p11()->C_FindObjectsFinal(s));
        }
        if (b.empty() && (n != 1))
        {
            b = "C_FindObjects found " + std::to_string(n) + " keys, not 1";
        }
        std::vector<CK_BYTE> ct;
        if (b.empty())
        {
            b = check("C_Encrypt", CKR_OK, encrypt(s, found[0], ct));
        }
        if (b.empty() && (ct != reference))
        {
            b = "the child's ciphertext differs from the parent's";
        }
        return b;
    });
    EXPECT_EQ("", bad) << "a child that starts fresh reads the parent's token key from the store";
    std::vector<CK_BYTE> ct;
    EXPECT_CKR_OK(encrypt(s_, key, ct)) << "the parent's device session is unharmed";
    EXPECT_EQ(reference, ct);
}

TEST(fork_unloaded_child, forks_after_unloading_the_module)
{
    SUBPROCESS_ONLY();
    Pkcs11Module::instance().unload();
    void *still = dlopen(Pkcs11Module::module_path(), RTLD_NOW | RTLD_NOLOAD);
    if (still != nullptr)
    {
        dlclose(still); /* drop the reference RTLD_NOLOAD took */
    }
    ASSERT_EQ(nullptr, still) << "the module is unloaded, so a handler it left would dangle";
    SubprocessModule::report("unloaded", "1");
    EXPECT_EQ("", run_in_child([] { return std::string(); }))
        << "fork() calls no handler of an unloaded module";
}

TEST(fork_unloaded, fork_after_the_module_is_unloaded_is_harmless)
{
    SubprocessModule::Result child =
        SubprocessModule::run("fork_unloaded_child.forks_after_unloading_the_module", {});
    EXPECT_EQ("1", child.values["ran"]) << "the child case did not run";
    EXPECT_EQ("1", child.values["unloaded"])
        << "the module stayed loaded, so the fork proved nothing";
    EXPECT_EQ(0, child.exit_code) << "glibc drops a module's fork handlers when it is unloaded";
}

namespace
{

/// Set by fork_restart_child: the module's next fork handler registration
/// forks once, right after it, as another thread's fork during the module's
/// first C_Initialize would.
std::atomic<bool> g_fork_on_register{ false };
bool g_restart_forked = false;
/// What the child of that fork returned, "" for success.
std::string g_restart_child;

/// Whether `fn` lies in the loaded module.
bool in_module(void (*fn)(void))
{
    Dl_info f{};
    Dl_info m{};
    return (p11() != nullptr) && (dladdr(reinterpret_cast<void *>(fn), &f) != 0) &&
           (dladdr(reinterpret_cast<void *>(p11()->C_Initialize), &m) != 0) &&
           (f.dli_fbase == m.dli_fbase);
}

} // namespace

/// glibc links its pthread_atfork into each library, and it registers through
/// this libc function, so the module's registration finds the copy here first.
extern "C" int __register_atfork(
    void (*prepare)(void),
    void (*parent)(void),
    void (*child)(void),
    void *dso
)
{
    using register_fn = int (*)(void (*)(void), void (*)(void), void (*)(void), void *);
    static auto real = reinterpret_cast<register_fn>(dlsym(RTLD_NEXT, "__register_atfork"));
    int rc = real(prepare, parent, child, dso);
    if (in_module(prepare) && g_fork_on_register.exchange(false))
    {
        g_restart_forked = true;
        g_restart_child = run_in_child([] {
            /* The parent is still inside the module's once initializer, so
             * glibc runs it again for this C_Initialize. */
            (void)p11()->C_Initialize(nullptr);
            return run_in_child([] { return std::string(); });
        });
    }
    return rc;
}

TEST(fork_restart_child, forks_while_c_initialize_registers_the_handlers)
{
    SUBPROCESS_ONLY();
    Pkcs11Module::instance().unload();
    g_fork_on_register = true;
    Pkcs11Module::instance().load();
    SubprocessModule::report("forked", g_restart_forked ? "1" : "0");
    SubprocessModule::report("child", g_restart_child);
}

TEST(fork_restart, a_child_forked_while_the_handlers_are_registered_can_fork)
{
    SubprocessModule::Result child = SubprocessModule::run(
        "fork_restart_child.forks_while_c_initialize_registers_the_handlers",
        {},
        2 * kHangDeadline
    );
    EXPECT_EQ("1", child.values["ran"]) << "the child case did not run";
    EXPECT_EQ("1", child.values["forked"])
        << "no fork landed in the module's registration, so the case proved nothing";
    EXPECT_EQ("", child.values["child"])
        << "that child registers the handlers once, so its own fork does not hang";
    EXPECT_EQ(0, child.exit_code);
}
