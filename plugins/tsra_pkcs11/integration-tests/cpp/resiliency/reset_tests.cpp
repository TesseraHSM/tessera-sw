// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/// @file reset_tests.cpp
///
/// A reset of the partition, what a live migration or a firmware recovery
/// does to the device, is invisible to PKCS#11 callers: the SDK restores the
/// partition with the material C_Login stored (material_tests.cpp), in the
/// process whose call meets the reset or in the next one that logs in, also
/// when the reset falls while that login waits for the directory's lock, and
/// the token keys work on, giving the same ciphertext. Sessions, the login,
/// object handles and operations in progress stay; a recovery that fails
/// keeps them too, and a key operation then returns CKR_USER_NOT_LOGGED_IN
/// (-29; the status map's rows are in tests/aes_template_test.c). One order
/// is a known limit: when a process that was not logged in provisions the
/// reset partition first, the SDK does not advance its restore epoch, and the
/// processes logged in before must log in again. A login after a reset
/// without the stored masked owner backup key is refused and leaves no new
/// endorsement key behind. The reset comes
/// from utils/reset.hpp. Each case runs on a simulator of its own
/// (utils/private_device.hpp), so neither the reset nor the material touches
/// the device the rest of the suite shares; the work runs as reset_child.* in
/// processes of their own. More faults are in fault_tests.cpp.

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <gtest/gtest.h>
#include <memory>
#include <string>
#include <sys/file.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include "tsra_pkcs11_resiliency.h"
#include "utils/aes_helpers.hpp"
#include "utils/deadline.hpp"
#include "utils/ec_helpers.hpp"
#include "utils/host_crypto.hpp"
#include "utils/module.hpp"
#include "utils/private_device.hpp"
#include "utils/reset.hpp"
#include "utils/subprocess.hpp"
#include "utils/surviving_key.hpp"
#include "utils/unwrap_helpers.hpp"

namespace
{

/// The token keys of the AES families a child makes before its reset.
constexpr std::array<std::pair<CK_MECHANISM_TYPE, const char *>, 3> kFamilies = { {
    { CKM_AES_CBC, "reset-cbc" },
    { CKM_AES_GCM, "reset-gcm" },
    { CKM_AES_XTS, "reset-xts" },
} };

/// The AES-256 key the host wraps for the partition's unwrapping key, and the
/// value of its bytes: any fixed one.
constexpr size_t kAesKeyBytes = 32;
constexpr CK_BYTE kWrappedKeyFill = 0x42;

/// C_Login as CKU_USER with the test PIN and its last byte changed.
CK_RV login_wrong_pin(CK_SESSION_HANDLE s)
{
    std::string pin = Pkcs11Module::pin();
    pin.back() ^= 1;
    return p11()->C_Login(
        s,
        CKU_USER,
        reinterpret_cast<CK_UTF8CHAR_PTR>(pin.data()),
        static_cast<CK_ULONG>(pin.size())
    );
}

} // namespace

class reset : public ::testing::Test
{
};

class reset_child : public PublicSession
{
};

TEST_F(reset_child, makes_the_shared_key)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    std::string c;
    ASSERT_NO_FATAL_FAILURE(make_shared_key(s_, c));
    SubprocessModule::report("c", c);
}

TEST_F(reset_child, logs_in_and_encrypts)
{
    SUBPROCESS_ONLY();
    CK_RV rv = login_user(s_);
    SubprocessModule::report("login", std::to_string(rv));
    ASSERT_CKR_OK(rv);
    std::string c;
    ASSERT_NO_FATAL_FAILURE(shared_key_ciphertext(s_, c));
    SubprocessModule::report("c", c);
}

TEST_F(reset_child, resets_the_partition)
{
    SUBPROCESS_ONLY();
    ASSERT_NO_FATAL_FAILURE(reset_partition());
}

TEST_F(reset, a_new_process_logs_in_after_a_reset)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    std::string c0 = dev.run("reset_child.makes_the_shared_key").values["c"];
    ASSERT_FALSE(c0.empty());
    dev.run("reset_child.resets_the_partition");

    SubprocessModule::Result after = dev.run("reset_child.logs_in_and_encrypts");
    EXPECT_EQ(std::to_string(CKR_OK), after.values["login"])
        << "the login restores the reset partition with the stored material";
    EXPECT_EQ(c0, after.values["c"]) << "the token key is the same key after the reset";
}

TEST_F(reset_child, restores_and_a_new_process_follows)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    std::string c0;
    ASSERT_NO_FATAL_FAILURE(make_shared_key(s_, c0));
    const char *dir = std::getenv("TSRA_PKCS11_RESILIENCY_DIR");
    ASSERT_NE(nullptr, dir);
    uint64_t before = stored_epoch(dir);

    ASSERT_NO_FATAL_FAILURE(reset_partition());
    std::string c1;
    ASSERT_NO_FATAL_FAILURE(shared_key_ciphertext(s_, c1))
        << "this process's next call restores the partition";
    EXPECT_EQ(c0, c1);
    EXPECT_GT(stored_epoch(dir), before) << "the SDK's restore advanced the stored epoch";

    SubprocessModule::Result other = SubprocessModule::run("reset_child.logs_in_and_encrypts", {});
    EXPECT_EQ(0, other.exit_code) << "a new process logs in on the restored partition";
    EXPECT_EQ(c0, other.values["c"]) << "and uses the token key";
    std::string c2;
    ASSERT_NO_FATAL_FAILURE(shared_key_ciphertext(s_, c2)) << "this process works on";
    EXPECT_EQ(c0, c2);
}

TEST_F(reset, the_logged_in_process_restores_and_a_new_one_follows)
{
    RUN_ON_PRIVATE_DEVICE("reset_child.restores_and_a_new_process_follows");
}

TEST_F(reset_child, loses_its_login_when_a_new_process_provisions_first)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    std::string c0;
    ASSERT_NO_FATAL_FAILURE(make_shared_key(s_, c0));
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    ASSERT_NO_FATAL_FAILURE(find_shared_key(s_, key));

    ASSERT_NO_FATAL_FAILURE(reset_partition());
    SubprocessModule::Result other = SubprocessModule::run("reset_child.logs_in_and_encrypts", {});
    ASSERT_EQ(0, other.exit_code) << "a new process's first login provisions the partition again";
    EXPECT_EQ(c0, other.values["c"]);

    // A limit, pinned until the SDK advances its restore epoch for a
    // provisioning through tsra_part_init: this process's device session
    // belongs to the earlier provisioning, the SDK does not reopen it, and its
    // renegotiation fails for good (-29).
    auto start = std::chrono::steady_clock::now();
    CK_BYTE iv[kAesBlock] = { 0 };
    CK_MECHANISM cbc = { CKM_AES_CBC, iv, sizeof(iv) };
    EXPECT_CKR(CKR_USER_NOT_LOGGED_IN, p11()->C_EncryptInit(s_, &cbc, key))
        << "the device session of the earlier provisioning is gone";
    EXPECT_GE(std::chrono::steady_clock::now() - start, kRetriesAtLeast)
        << "after the SDK's retries";

    ASSERT_CKR_OK(p11()->C_Logout(s_));
    ASSERT_CKR_OK(login_user(s_)) << "a new login opens a device session of its own";
    std::string c1;
    ASSERT_NO_FATAL_FAILURE(shared_key_ciphertext(s_, c1));
    EXPECT_EQ(c0, c1) << "with the same token key";
}

TEST_F(reset, older_logins_end_when_a_new_process_provisions_first_today)
{
    RUN_ON_PRIVATE_DEVICE(
        "reset_child.loses_its_login_when_a_new_process_provisions_first",
        {},
        kRecoveryDeadline
    );
}

TEST_F(reset_child, a_refused_pin_is_not_kept_for_the_restore)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_)) << "provisions the partition with the test PIN";
    std::string c0;
    ASSERT_NO_FATAL_FAILURE(make_shared_key(s_, c0));
    ASSERT_CKR_OK(p11()->C_Logout(s_));
    ASSERT_CKR(CKR_FUNCTION_FAILED, login_wrong_pin(s_)) << "a wrong PIN on a live partition";

    ASSERT_NO_FATAL_FAILURE(reset_partition());
    EXPECT_CKR_OK(login_user(s_)
    ) << "the restore inside this login uses the PIN of the last successful login";
    std::string c1;
    ASSERT_NO_FATAL_FAILURE(shared_key_ciphertext(s_, c1));
    EXPECT_EQ(c0, c1);
    ASSERT_CKR_OK(p11()->C_Logout(s_));
    EXPECT_CKR(CKR_FUNCTION_FAILED, login_wrong_pin(s_)) << "the wrong PIN is still wrong";
}

TEST_F(reset, a_refused_pin_is_not_kept_for_the_restore)
{
    RUN_ON_PRIVATE_DEVICE("reset_child.a_refused_pin_is_not_kept_for_the_restore");
}

TEST_F(reset_child, logs_in)
{
    SUBPROCESS_ONLY();
    SubprocessModule::report("login", std::to_string(login_user(s_)));
}

TEST_F(reset, the_first_login_after_a_reset_sets_the_credential)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    std::string c0 = dev.run("reset_child.makes_the_shared_key").values["c"];
    ASSERT_FALSE(c0.empty());
    dev.run("reset_child.resets_the_partition");

    // A documented risk, not a wish: the partition has no credential after a
    // reset, and the stored material brings the old keys back to whichever
    // login provisions it first.
    std::string other = Pkcs11Module::pin();
    other.back() ^= 1;
    const std::vector<std::string> other_pin = { "TSRA_PKCS11_TEST_PIN=" + other };
    SubprocessModule::Result first = dev.run("reset_child.logs_in_and_encrypts", other_pin);
    EXPECT_EQ(std::to_string(CKR_OK), first.values["login"]) << "another PIN provisions it";
    EXPECT_EQ(c0, first.values["c"]) << "and gets the old token key";
    EXPECT_EQ(std::to_string(CKR_FUNCTION_FAILED), dev.run("reset_child.logs_in").values["login"])
        << "the PIN of before the reset is now the wrong one";
}

TEST_F(reset, a_reset_while_a_first_login_waits_for_the_lock_is_restored_by_that_login)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    std::string c0 = dev.run("reset_child.makes_the_shared_key").values["c"];
    ASSERT_FALSE(c0.empty());

    // This case holds the directory's lock, as a process that restores the
    // partition does, so a new process's C_Login stops after it opened the
    // partition and before its first device call; the reset falls there.
    const std::string lock = dev.resiliency_dir() + "/.lock";
    int fd = open(lock.c_str(), O_RDWR | O_CLOEXEC);
    ASSERT_GE(fd, 0) << lock;
    ASSERT_EQ(0, flock(fd, LOCK_EX));
    SubprocessModule::Result login;
    std::thread child([&] {
        login = SubprocessModule::run("reset_child.logs_in_and_encrypts", dev.env());
    });
    auto until = std::chrono::steady_clock::now() + kHangDeadline;
    while ((flock_waiters(lock) == 0) && (std::chrono::steady_clock::now() < until))
    {
        std::this_thread::sleep_for(kChildPoll);
    }
    size_t waiting = flock_waiters(lock);
    if (waiting == 1)
    {
        dev.run("reset_child.resets_the_partition");
    }
    close(fd); // releases the lock
    child.join();
    ASSERT_EQ(1u, waiting) << "the first login waits for the directory's lock";
    EXPECT_EQ(std::to_string(CKR_OK), login.values["login"])
        << "the login finds the partition reset and restores it with the stored material";
    EXPECT_EQ(c0, login.values["c"]) << "the token key is the same key";
}

TEST_F(reset, a_login_after_a_reset_without_the_masked_key_is_function_failed)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    std::string c0 = dev.run("reset_child.makes_the_shared_key").values["c"];
    ASSERT_FALSE(c0.empty());
    dev.run("reset_child.resets_the_partition");

    const std::string &dir = dev.resiliency_dir();
    std::vector<unsigned char> mobk = read_file(dir, TSRA_PKCS11_RES_MOBK);
    ASSERT_FALSE(mobk.empty());
    ASSERT_TRUE(std::filesystem::remove(dir + "/" + TSRA_PKCS11_RES_MOBK));
    EXPECT_EQ(std::to_string(CKR_FUNCTION_FAILED), dev.run("reset_child.logs_in").values["login"])
        << "the device keeps the owner backup key over a reset, so only the masked one restores";
    EXPECT_TRUE(read_file(dir, TSRA_PKCS11_RES_MOBK).empty()) << "the refused login wrote none";

    ASSERT_TRUE(write_file(dir, TSRA_PKCS11_RES_MOBK, mobk));
    SubprocessModule::Result after = dev.run("reset_child.logs_in_and_encrypts");
    EXPECT_EQ(std::to_string(CKR_OK), after.values["login"])
        << "with the file back the login restores the partition";
    EXPECT_EQ(c0, after.values["c"]) << "and the token key is the same key";
}

TEST_F(reset, a_login_after_a_reset_with_an_emptied_dir_is_function_failed_and_leaves_no_key)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    std::string c0 = dev.run("reset_child.makes_the_shared_key").values["c"];
    ASSERT_FALSE(c0.empty());
    dev.run("reset_child.resets_the_partition");

    // Every file goes into a subdirectory, which the simulator's cleanup
    // removes with the directory: the module and the SDK use fixed names only.
    const std::filesystem::path dir = dev.resiliency_dir();
    const std::filesystem::path aside = dir / "aside";
    ASSERT_TRUE(std::filesystem::create_directory(aside));
    std::vector<std::filesystem::path> names;
    for (const std::filesystem::directory_entry &e : std::filesystem::directory_iterator(dir))
    {
        if (e.path() != aside)
        {
            names.push_back(e.path().filename());
        }
    }
    for (const std::filesystem::path &n : names)
    {
        std::filesystem::rename(dir / n, aside / n);
    }
    ASSERT_TRUE(std::filesystem::exists(aside / TSRA_PKCS11_RES_MOBK));
    ASSERT_TRUE(std::filesystem::exists(aside / TSRA_PKCS11_RES_POTA_PRIV));

    EXPECT_EQ(std::to_string(CKR_FUNCTION_FAILED), dev.run("reset_child.logs_in").values["login"])
        << "the device keeps the owner backup key over a reset, so only the masked one restores";
    EXPECT_FALSE(std::filesystem::exists(dir / TSRA_PKCS11_RES_POTA_PRIV))
        << "the refused login leaves no new endorsement key, which would sign a later restore";
    EXPECT_FALSE(std::filesystem::exists(dir / TSRA_PKCS11_RES_POTA_PUB));
    EXPECT_FALSE(std::filesystem::exists(dir / TSRA_PKCS11_RES_MOBK));

    for (const std::filesystem::path &n : names)
    {
        std::filesystem::rename(aside / n, dir / n);
    }
    SubprocessModule::Result after = dev.run("reset_child.logs_in_and_encrypts");
    EXPECT_EQ(std::to_string(CKR_OK), after.values["login"])
        << "with the directory back the login restores the partition";
    EXPECT_EQ(c0, after.values["c"]) << "and the token key is the same key";
}

TEST_F(reset_child, every_key_family_gives_c0_again_after_a_reset)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    std::vector<std::unique_ptr<SurvivingKey>> keys;
    for (auto [mech, label] : kFamilies)
    {
        CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
        ASSERT_CKR_OK(gen_family_key(s_, mech, CK_TRUE, CK_TRUE, label, &key));
        keys.push_back(std::make_unique<SurvivingKey>(s_, key, mech));
    }
    CK_OBJECT_HANDLE ec_pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE ec_prv = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(gen_p256(s_, &ec_pub, &ec_prv));
    keys.push_back(std::make_unique<SurvivingKey>(s_, ec_prv, "P-256", ec_point(s_, ec_pub)));
    for (auto &k : keys)
    {
        ASSERT_NO_FATAL_FAILURE(k->record());
    }
    // The partition's unwrapping key comes back from the stored masked
    // unwrapping key: a blob wrapped for it before the reset unwraps after it.
    CK_OBJECT_HANDLE wrap_pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE wrap_prv = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(gen_unwrapping_pair(s_, &wrap_pub, &wrap_prv));
    std::vector<CK_BYTE> n;
    std::vector<CK_BYTE> e;
    ASSERT_CKR_OK(get_bytes(s_, wrap_pub, CKA_MODULUS, n));
    ASSERT_CKR_OK(get_bytes(s_, wrap_pub, CKA_PUBLIC_EXPONENT, e));
    host::Pkey host_pub = host::rsa_public(n, e);
    const host::Bytes aes_key(kAesKeyBytes, kWrappedKeyFill);
    RsaAesMechanism wrap;
    host::Bytes blob = rsa_aes_blob(host_pub.get(), "SHA256", aes_key, CKM_AES_CBC);

    ASSERT_NO_FATAL_FAILURE(reset_partition());
    for (auto &k : keys)
    {
        ASSERT_NO_FATAL_FAILURE(k->check("a reset"));
    }
    CK_OBJECT_HANDLE unwrapped = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(unwrap_key(s_, wrap_prv, &wrap.mech, blob, CKM_AES_CBC, &unwrapped))
        << "the unwrapping key works after the reset";
    CK_BYTE iv[kAesBlock] = { 0 };
    CK_MECHANISM cbc = { CKM_AES_CBC, iv, sizeof(iv) };
    std::vector<CK_BYTE> c;
    ASSERT_CKR_OK(crypt_oneshot(s_, true, &cbc, unwrapped, pattern(kAesBlock), c));
    host::Bytes want =
        host::aes_cbc_encrypt(aes_key, host::Bytes(iv, iv + kAesBlock), pattern(kAesBlock), false);
    EXPECT_EQ(want, host::Bytes(c.begin(), c.end())) << "and unwraps the key the host wrapped";
}

TEST_F(reset_child, a_private_token_object_reads_back_after_a_reset)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    CK_OBJECT_CLASS cls = CKO_DATA;
    CK_BBOOL yes = CK_TRUE;
    const std::string value = "sealed through the device";
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &cls, sizeof(cls) },
        { CKA_TOKEN, &yes, sizeof(yes) },
        { CKA_PRIVATE, &yes, sizeof(yes) },
        { CKA_VALUE, const_cast<char *>(value.data()), static_cast<CK_ULONG>(value.size()) },
    };
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(p11()->C_CreateObject(s_, tmpl, 4, &obj));

    ASSERT_NO_FATAL_FAILURE(reset_partition());
    std::vector<CK_BYTE> read;
    ASSERT_CKR_OK(get_bytes(s_, obj, CKA_VALUE, read))
        << "the record key unmasks again after the reset";
    EXPECT_EQ(value, std::string(read.begin(), read.end()));
}

TEST_F(reset_child, sessions_and_login_survive_a_reset)
{
    SUBPROCESS_ONLY();
    CK_SESSION_HANDLE ro = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(p11()->C_OpenSession(kSlot, CKF_SERIAL_SESSION, nullptr, nullptr, &ro));
    ASSERT_CKR_OK(login_user(s_));
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(gen_family_key(s_, CKM_AES_CBC, CK_FALSE, CK_TRUE, "reset-session", &key));
    SurvivingKey k(s_, key, CKM_AES_CBC);
    ASSERT_NO_FATAL_FAILURE(k.record());

    ASSERT_NO_FATAL_FAILURE(reset_partition());
    ASSERT_NO_FATAL_FAILURE(k.check("a reset")) << "the session key, by its old handle";
    for (auto [s, want] :
         { std::pair{ s_, CKS_RW_USER_FUNCTIONS }, std::pair{ ro, CKS_RO_USER_FUNCTIONS } })
    {
        CK_SESSION_INFO info{};
        ASSERT_CKR_OK(p11()->C_GetSessionInfo(s, &info));
        EXPECT_EQ(static_cast<CK_STATE>(want), info.state) << "the login stays on every session";
    }
    k.rebind(ro, key);
    ASSERT_NO_FATAL_FAILURE(k.check("a reset, through the other session"));
    ASSERT_CKR_OK(p11()->C_CloseSession(ro));
}

TEST_F(reset_child, a_multipart_operation_survives_a_reset)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(gen_family_key(s_, CKM_AES_CBC, CK_FALSE, CK_TRUE, "reset-stream", &key));
    CK_BYTE iv[kAesBlock] = { 0 };
    CK_MECHANISM cbc = { CKM_AES_CBC_PAD, iv, sizeof(iv) };
    const std::vector<CK_BYTE> in = pattern(3 * kAesBlock);
    std::vector<CK_BYTE> whole;
    ASSERT_CKR_OK(crypt_oneshot(s_, true, &cbc, key, in, whole));

    std::vector<CK_BYTE> out(whole.size() + kAesBlock);
    CK_ULONG pos = 0;
    CK_ULONG n = static_cast<CK_ULONG>(out.size());
    ASSERT_CKR_OK(p11()->C_EncryptInit(s_, &cbc, key));
    ASSERT_CKR_OK(
        p11()->C_EncryptUpdate(s_, const_cast<CK_BYTE_PTR>(in.data()), kAesBlock, out.data(), &n)
    );
    pos += n;
    ASSERT_NO_FATAL_FAILURE(reset_partition());
    n = static_cast<CK_ULONG>(out.size() - pos);
    ASSERT_CKR_OK(p11()->C_EncryptUpdate(
        s_,
        const_cast<CK_BYTE_PTR>(in.data() + kAesBlock),
        2 * kAesBlock,
        out.data() + pos,
        &n
    )) << "the stream's device key is restored";
    pos += n;
    n = static_cast<CK_ULONG>(out.size() - pos);
    ASSERT_CKR_OK(p11()->C_EncryptFinal(s_, out.data() + pos, &n));
    out.resize(pos + n);
    EXPECT_EQ(whole, out) << "the parts give the one-shot ciphertext";

    // An ECDSA signature over parts the reset falls between, checked on the host.
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE prv = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(gen_p256(s_, &pub, &prv));
    std::vector<CK_BYTE> point = ec_point(s_, pub);
    ASSERT_FALSE(point.empty());
    CK_MECHANISM ecdsa = { CKM_ECDSA_SHA256, nullptr, 0 };
    ASSERT_CKR_OK(p11()->C_SignInit(s_, &ecdsa, prv));
    ASSERT_CKR_OK(p11()->C_SignUpdate(s_, const_cast<CK_BYTE_PTR>(in.data()), kAesBlock));
    ASSERT_NO_FATAL_FAILURE(reset_partition());
    ASSERT_CKR_OK(
        p11()->C_SignUpdate(s_, const_cast<CK_BYTE_PTR>(in.data() + kAesBlock), 2 * kAesBlock)
    );
    CK_ULONG sig_len = 0;
    ASSERT_CKR_OK(p11()->C_SignFinal(s_, nullptr, &sig_len));
    std::vector<CK_BYTE> sig(sig_len);
    ASSERT_CKR_OK(p11()->C_SignFinal(s_, sig.data(), &sig_len));
    sig.resize(sig_len);
    host::Pkey host_pub = host::ec_public("P-256", point);
    EXPECT_TRUE(host::ecdsa_verify(host_pub.get(), "SHA256", in, sig))
        << "the signature over every part verifies";
}

TEST_F(reset_child, logout_and_login_work_after_a_reset)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    std::string c0;
    ASSERT_NO_FATAL_FAILURE(make_shared_key(s_, c0));
    ASSERT_NO_FATAL_FAILURE(reset_partition());
    ASSERT_CKR_OK(p11()->C_Logout(s_));
    ASSERT_CKR_OK(login_user(s_)) << "a new login on the restored partition";
    std::string c1;
    ASSERT_NO_FATAL_FAILURE(shared_key_ciphertext(s_, c1));
    EXPECT_EQ(c0, c1);
}

TEST_F(reset_child, a_failed_key_recovery_is_user_not_logged_in_and_the_login_stays)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(gen_family_key(s_, CKM_AES_CBC, CK_FALSE, CK_TRUE, "reset-session", &key));
    SurvivingKey k(s_, key, CKM_AES_CBC);
    ASSERT_NO_FATAL_FAILURE(k.record());
    ASSERT_NO_FATAL_FAILURE(reset_partition());
    ASSERT_NO_FATAL_FAILURE(k.check("a reset with the material in place"));

    // The SDK reads the stored backup masking key before it sends anything to
    // the device, so a directory in its place fails every restore and clears
    // nothing. A missing one fails the same way, also with mobk.bin gone (the
    // SDK keeps the masked owner backup key in memory): read as "none yet",
    // it would let the device make a new masking key, and no stored key
    // would unmask again.
    const std::string dir = std::getenv("TSRA_PKCS11_RESILIENCY_DIR");
    const std::string bmk = dir + "/tsra_bmk";
    const std::string mobk = dir + "/" + TSRA_PKCS11_RES_MOBK;
    struct Damage
    {
        const char *what;
        bool as_dir;
        bool with_mobk;
    };
    for (const Damage &d : { Damage{ "a directory in its place", true, false },
                             Damage{ "the backup masking key missing", false, false },
                             Damage{ "both masked keys missing", false, true } })
    {
        SCOPED_TRACE(d.what);
        ASSERT_EQ(0, std::rename(bmk.c_str(), (bmk + ".saved").c_str()));
        if (d.as_dir)
        {
            ASSERT_EQ(0, mkdir(bmk.c_str(), 0700));
        }
        if (d.with_mobk)
        {
            ASSERT_EQ(0, std::rename(mobk.c_str(), (mobk + ".saved").c_str()));
        }
        ASSERT_NO_FATAL_FAILURE(reset_partition());
        auto start = std::chrono::steady_clock::now();
        CK_BYTE iv[kAesBlock] = { 0 };
        CK_MECHANISM cbc = { CKM_AES_CBC, iv, sizeof(iv) };
        std::vector<CK_BYTE> c;
        EXPECT_CKR(
            CKR_USER_NOT_LOGGED_IN,
            crypt_oneshot(s_, true, &cbc, key, pattern(kAesBlock), c)
        ) << "the SDK could not renegotiate the device session (-29)";
        EXPECT_GE(std::chrono::steady_clock::now() - start, kRetriesAtLeast)
            << "after the SDK's retries";
        CK_SESSION_INFO info{};
        ASSERT_CKR_OK(p11()->C_GetSessionInfo(s_, &info));
        EXPECT_EQ(static_cast<CK_STATE>(CKS_RW_USER_FUNCTIONS), info.state)
            << "the session and the login stay";

        if (d.as_dir)
        {
            ASSERT_EQ(0, rmdir(bmk.c_str()));
        }
        ASSERT_EQ(0, std::rename((bmk + ".saved").c_str(), bmk.c_str()));
        if (d.with_mobk)
        {
            ASSERT_EQ(0, std::rename((mobk + ".saved").c_str(), mobk.c_str()));
        }
        ASSERT_NO_FATAL_FAILURE(k.check("the material came back")) << "the caller retries";
    }
}

TEST_F(reset, every_key_family_gives_c0_again_after_a_reset)
{
    RUN_ON_PRIVATE_DEVICE("reset_child.every_key_family_gives_c0_again_after_a_reset");
}

TEST_F(reset, a_private_token_object_reads_back_after_a_reset)
{
    RUN_ON_PRIVATE_DEVICE("reset_child.a_private_token_object_reads_back_after_a_reset");
}

TEST_F(reset, sessions_and_login_survive_a_reset)
{
    RUN_ON_PRIVATE_DEVICE("reset_child.sessions_and_login_survive_a_reset");
}

TEST_F(reset, a_multipart_operation_survives_a_reset)
{
    RUN_ON_PRIVATE_DEVICE("reset_child.a_multipart_operation_survives_a_reset");
}

TEST_F(reset, logout_and_login_work_after_a_reset)
{
    RUN_ON_PRIVATE_DEVICE("reset_child.logout_and_login_work_after_a_reset");
}

TEST_F(reset, a_failed_key_recovery_is_user_not_logged_in_and_the_login_stays)
{
    RUN_ON_PRIVATE_DEVICE(
        "reset_child.a_failed_key_recovery_is_user_not_logged_in_and_the_login_stays",
        {},
        kRecoveryDeadline
    );
}
