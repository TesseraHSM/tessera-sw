// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/// @file material_tests.cpp
///
/// The recovery material C_Login keeps in the resiliency directory, so the
/// SDK can restore the partition after a reset: the first login stores the
/// masked owner backup key and creates the endorsement key pair, owner-only;
/// later logins and processes use them unchanged; a provisioned partition
/// without the stored masked key, or with an endorsement key pair that is
/// one-sided or not one P-384 pair, refuses C_Login, while a public file
/// alone before the first provisioning (an interrupted creation) is replaced
/// by a new pair. Concurrent first logins wait for the directory's lock. Each
/// case runs on a
/// simulator of its own (utils/private_device.hpp), with the work in children
/// (resiliency_material_child.*). The callbacks' file and lock rules are
/// unit-tested in tests/resiliency_test.c; the restore itself in
/// reset_tests.cpp.

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/x509.h>
#include <string>
#include <sys/file.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "tsra_pkcs11_config.h"
#include "tsra_pkcs11_resiliency.h"
#include "utils/deadline.hpp"
#include "utils/host_crypto.hpp"
#include "utils/module.hpp"
#include "utils/private_device.hpp"
#include "utils/subprocess.hpp"

namespace
{

/// The mode bits of `path`, or 0 when it does not exist.
mode_t mode_of(const std::string &path)
{
    struct stat st = {};
    return (lstat(path.c_str(), &st) == 0) ? (st.st_mode & 07777) : 0;
}

/// A file of `dir` as a regular 0600 file with at least `min` bytes.
void expect_owner_only_file(const std::string &dir, const char *name, size_t min)
{
    std::string path = dir + "/" + name;
    struct stat st = {};
    ASSERT_EQ(0, lstat(path.c_str(), &st)) << path << " exists";
    EXPECT_TRUE(S_ISREG(st.st_mode)) << path << " is a regular file";
    EXPECT_EQ(0600u, st.st_mode & 07777) << path << " is owner-only";
    EXPECT_GE(static_cast<size_t>(st.st_size), min) << path;
}

/// The C_Login result a resiliency_material_child.logs_in run reported.
std::string login_of(const PrivateDevice &dev)
{
    return dev.run("resiliency_material_child.logs_in").values["login"];
}

const std::string kOk = std::to_string(CKR_OK);
const std::string kFunctionFailed = std::to_string(CKR_FUNCTION_FAILED);

/// The processes whose first logins meet at the directory's lock.
constexpr size_t kFirstLogins = 2;

} // namespace

class resiliency_material : public ::testing::Test
{
};

class resiliency_material_child : public PublicSession
{
};

TEST_F(resiliency_material_child, logs_in)
{
    SUBPROCESS_ONLY();
    CK_RV rv = login_user(s_);
    SubprocessModule::report("login", std::to_string(rv));
    if (rv == CKR_OK)
    {
        EXPECT_CKR_OK(p11()->C_Logout(s_));
        EXPECT_CKR_OK(login_user(s_)) << "a second login in the process";
    }
}

TEST_F(resiliency_material_child, makes_the_shared_key)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    std::string c;
    ASSERT_NO_FATAL_FAILURE(make_shared_key(s_, c));
    SubprocessModule::report("c", c);
}

TEST_F(resiliency_material_child, logs_in_and_encrypts)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    std::string c;
    ASSERT_NO_FATAL_FAILURE(shared_key_ciphertext(s_, c));
    SubprocessModule::report("c", c);
}

TEST_F(resiliency_material_child, logs_in_after_the_settings_moved)
{
    SUBPROCESS_ONLY();
    // After C_Initialize, the resiliency setting moves into the active
    // store's slot directory and the store setting moves away, so a check of
    // the new settings alone finds no overlap; both would flock one .lock.
    const char *store = std::getenv("TSRA_PKCS11_STORE_DIR");
    ASSERT_NE(nullptr, store);
    const std::string slot0 = std::string(store) + "/slot-0";
    ASSERT_EQ(0, setenv("TSRA_PKCS11_STORE_DIR", (std::string(store) + "-moved").c_str(), 1));
    ASSERT_EQ(0, setenv("TSRA_PKCS11_RESILIENCY_DIR", slot0.c_str(), 1));
    SubprocessModule::report("login", std::to_string(login_user(s_)));
    bool in_store = std::filesystem::exists(slot0 + "/" + TSRA_PKCS11_RES_MOBK);
    SubprocessModule::report("in_store", in_store ? "1" : "0");
}

TEST_F(resiliency_material, the_login_keeps_the_directory_c_initialize_checked)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    SubprocessModule::Result r =
        dev.run("resiliency_material_child.logs_in_after_the_settings_moved");
    EXPECT_EQ(kOk, r.values["login"]);
    expect_owner_only_file(dev.resiliency_dir(), TSRA_PKCS11_RES_MOBK, P11_OBK_LEN);
    EXPECT_EQ("0", r.values["in_store"]) << "nothing went into the store's slot directory";
}

TEST_F(resiliency_material, first_login_writes_the_masked_owner_backup_key_and_the_endorsement_key)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    const std::string &dir = dev.resiliency_dir();
    ASSERT_TRUE(read_file(dir, TSRA_PKCS11_RES_MOBK).empty()) << "nothing before the login";

    EXPECT_EQ(kOk, login_of(dev));
    EXPECT_EQ(0700u, mode_of(dir)) << "the directory stays owner-only";
    expect_owner_only_file(dir, TSRA_PKCS11_RES_MOBK, P11_OBK_LEN);
    expect_owner_only_file(dir, TSRA_PKCS11_RES_POTA_PRIV, 1);
    expect_owner_only_file(dir, TSRA_PKCS11_RES_POTA_PUB, 1);
    // The OpenSSL provider reads the same files by these names.
    for (const char *name : { "mobk.bin", "pota_private_key.der", "pota_public_key.der" })
    {
        EXPECT_TRUE(std::filesystem::exists(dir + "/" + name)) << name << " is the provider's name";
    }

    // The provider's format: a P-384 SubjectPublicKeyInfo.
    std::vector<unsigned char> spki = read_file(dir, TSRA_PKCS11_RES_POTA_PUB);
    ASSERT_FALSE(spki.empty());
    const unsigned char *p = spki.data();
    host::Pkey pub(
        d2i_PUBKEY_ex(nullptr, &p, static_cast<long>(spki.size()), host::libctx(), nullptr)
    );
    ASSERT_NE(nullptr, pub.get()) << "the public file is an SPKI DER";
    char group[sizeof(SN_secp384r1)] = {};
    size_t len = 0;
    EXPECT_EQ(1, EVP_PKEY_get_group_name(pub.get(), group, sizeof(group), &len));
    EXPECT_STREQ(SN_secp384r1, group) << "the endorsement key is on P-384";
}

TEST_F(resiliency_material, endorsement_key_stays_the_same_across_logins_and_processes)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    const std::string &dir = dev.resiliency_dir();
    ASSERT_EQ(kOk, login_of(dev)) << "provisions, then logs in again in the same process";
    std::vector<unsigned char> priv = read_file(dir, TSRA_PKCS11_RES_POTA_PRIV);
    std::vector<unsigned char> pub = read_file(dir, TSRA_PKCS11_RES_POTA_PUB);
    std::vector<unsigned char> mobk = read_file(dir, TSRA_PKCS11_RES_MOBK);
    ASSERT_FALSE(priv.empty());
    ASSERT_FALSE(pub.empty());
    ASSERT_FALSE(mobk.empty());

    ASSERT_EQ(kOk, login_of(dev)) << "a second process";
    EXPECT_EQ(priv, read_file(dir, TSRA_PKCS11_RES_POTA_PRIV)) << "the partition keeps one key";
    EXPECT_EQ(pub, read_file(dir, TSRA_PKCS11_RES_POTA_PUB));
    EXPECT_EQ(mobk, read_file(dir, TSRA_PKCS11_RES_MOBK)) << "only provisioning writes it";
}

TEST_F(resiliency_material, second_process_logs_in_with_the_stored_material)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    std::string c0 = dev.run("resiliency_material_child.makes_the_shared_key").values["c"];
    ASSERT_FALSE(c0.empty());
    SubprocessModule::Result second = dev.run("resiliency_material_child.logs_in_and_encrypts");
    EXPECT_EQ(c0, second.values["c"]) << "the second process uses the first one's token key";
}

TEST_F(resiliency_material, missing_masked_owner_backup_key_is_function_failed)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    const std::string &dir = dev.resiliency_dir();
    ASSERT_EQ(kOk, login_of(dev)) << "provisions the partition";
    EXPECT_EQ(kOk, login_of(dev)) << "a second process logs in with the file present";

    std::vector<unsigned char> mobk = read_file(dir, TSRA_PKCS11_RES_MOBK);
    ASSERT_TRUE(std::filesystem::remove(dir + "/" + TSRA_PKCS11_RES_MOBK));
    EXPECT_EQ(kFunctionFailed, login_of(dev))
        << "a provisioned partition without its masked owner backup key could not be restored";
    EXPECT_TRUE(read_file(dir, TSRA_PKCS11_RES_MOBK).empty()) << "the refused login wrote none";

    ASSERT_TRUE(write_file(dir, TSRA_PKCS11_RES_MOBK, mobk));
    EXPECT_EQ(kOk, login_of(dev)) << "with the file back the login works again";
}

TEST_F(resiliency_material, missing_backup_masking_key_beside_the_masked_one_is_function_failed)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    const std::string &dir = dev.resiliency_dir();
    ASSERT_EQ(kOk, login_of(dev)) << "provisions the partition";

    // The SDK stores tsra_bmk before the module stores mobk.bin, so one
    // missing beside it was lost; read as none, the device would make a new
    // masking key at the next provisioning.
    std::vector<unsigned char> bmk = read_file(dir, TSRA_PKCS11_RES_BMK);
    ASSERT_FALSE(bmk.empty());
    ASSERT_TRUE(std::filesystem::remove(dir + "/" + TSRA_PKCS11_RES_BMK));
    EXPECT_EQ(kFunctionFailed, login_of(dev)) << "a lost backup masking key is not \"none yet\"";
    EXPECT_TRUE(read_file(dir, TSRA_PKCS11_RES_BMK).empty()) << "the refused login wrote none";

    ASSERT_TRUE(write_file(dir, TSRA_PKCS11_RES_BMK, bmk));
    EXPECT_EQ(kOk, login_of(dev)) << "with the file back the login works again";
}

TEST_F(resiliency_material, one_endorsement_key_file_is_function_failed)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    const std::string &dir = dev.resiliency_dir();
    ASSERT_EQ(kOk, login_of(dev)) << "provisions the partition";
    EXPECT_EQ(kOk, login_of(dev)) << "a second process logs in with both files";

    for (const char *gone : { TSRA_PKCS11_RES_POTA_PUB, TSRA_PKCS11_RES_POTA_PRIV })
    {
        SCOPED_TRACE(gone);
        std::vector<unsigned char> kept = read_file(dir, gone);
        ASSERT_TRUE(std::filesystem::remove(dir + "/" + gone));
        EXPECT_EQ(kFunctionFailed, login_of(dev)) << "half a key pair is refused, not completed";
        EXPECT_TRUE(read_file(dir, gone).empty()) << "the refused login made no new file";
        ASSERT_TRUE(write_file(dir, gone, kept));
    }
    EXPECT_EQ(kOk, login_of(dev)) << "with both files back the login works again";
}

TEST_F(resiliency_material, a_public_endorsement_file_alone_is_replaced_at_the_first_login)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    const std::string &dir = dev.resiliency_dir();
    // What a first login leaves that dies between the two files: the public
    // file of a key whose private file was never written.
    host::Pkey lost = host::ec_generate("P-384");
    ASSERT_NE(nullptr, lost.get());
    unsigned char *der = nullptr;
    int n = i2d_PUBKEY(lost.get(), &der);
    ASSERT_GT(n, 0);
    std::vector<unsigned char> stray(der, der + n);
    OPENSSL_free(der);
    ASSERT_TRUE(write_file(dir, TSRA_PKCS11_RES_POTA_PUB, stray));

    EXPECT_EQ(kOk, login_of(dev)) << "an unfinished pair on a fresh partition is made anew";
    std::vector<unsigned char> pub = read_file(dir, TSRA_PKCS11_RES_POTA_PUB);
    ASSERT_FALSE(pub.empty());
    EXPECT_NE(stray, pub) << "the stray public file is replaced";
    expect_owner_only_file(dir, TSRA_PKCS11_RES_POTA_PRIV, 1);
    EXPECT_EQ(kOk, login_of(dev)) << "a second process logs in with the new pair";
}

TEST_F(resiliency_material, mismatched_endorsement_key_files_are_function_failed)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    const std::string &dir = dev.resiliency_dir();
    ASSERT_EQ(kOk, login_of(dev)) << "provisions the partition";
    EXPECT_EQ(kOk, login_of(dev)) << "a second process logs in with the pair";
    std::vector<unsigned char> priv = read_file(dir, TSRA_PKCS11_RES_POTA_PRIV);
    std::vector<unsigned char> pub = read_file(dir, TSRA_PKCS11_RES_POTA_PUB);
    ASSERT_FALSE(pub.empty());

    // The last byte of the SPKI is the point's y coordinate: another public key.
    std::vector<unsigned char> other_pub = pub;
    other_pub.back() ^= 1;
    ASSERT_TRUE(write_file(dir, TSRA_PKCS11_RES_POTA_PUB, other_pub));
    EXPECT_EQ(kFunctionFailed, login_of(dev)) << "a public file of another key";

    // A whole pair, but on P-256: the device checks a P-384 endorsement.
    host::Pkey p256 = host::ec_generate("P-256");
    ASSERT_NE(nullptr, p256.get());
    unsigned char *der = nullptr;
    int n = i2d_PrivateKey(p256.get(), &der);
    ASSERT_GT(n, 0);
    std::vector<unsigned char> p256_priv(der, der + n);
    OPENSSL_free(der);
    der = nullptr;
    n = i2d_PUBKEY(p256.get(), &der);
    ASSERT_GT(n, 0);
    std::vector<unsigned char> p256_pub(der, der + n);
    OPENSSL_free(der);
    ASSERT_TRUE(write_file(dir, TSRA_PKCS11_RES_POTA_PRIV, p256_priv));
    ASSERT_TRUE(write_file(dir, TSRA_PKCS11_RES_POTA_PUB, p256_pub));
    EXPECT_EQ(kFunctionFailed, login_of(dev)) << "a consistent pair on another curve";

    ASSERT_TRUE(write_file(dir, TSRA_PKCS11_RES_POTA_PRIV, priv));
    ASSERT_TRUE(write_file(dir, TSRA_PKCS11_RES_POTA_PUB, pub));
    EXPECT_EQ(kOk, login_of(dev)) << "with the pair back the login works again";
}

TEST_F(resiliency_material, two_first_logins_at_once_both_succeed)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    // This case holds the directory's lock until every child's first login
    // waits for it, so the logins meet there: one provisions the fresh
    // partition and stores the masked key, the next then finds it provisioned.
    const std::string lock = dev.resiliency_dir() + "/.lock";
    int fd = open(lock.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, S_IRUSR | S_IWUSR);
    ASSERT_GE(fd, 0) << lock;
    ASSERT_EQ(0, flock(fd, LOCK_EX));
    std::vector<SubprocessModule::Result> results(kFirstLogins);
    std::atomic<size_t> finished{ 0 };
    std::vector<std::thread> children;
    for (size_t i = 0; i < kFirstLogins; i++)
    {
        children.emplace_back([&, i] {
            results[i] = SubprocessModule::run("resiliency_material_child.logs_in", dev.env());
            finished++;
        });
    }
    auto until = std::chrono::steady_clock::now() + kHangDeadline;
    while ((flock_waiters(lock) < kFirstLogins) && (finished == 0) &&
           (std::chrono::steady_clock::now() < until))
    {
        std::this_thread::sleep_for(kChildPoll);
    }
    size_t waiting = flock_waiters(lock);
    close(fd); // releases the lock
    for (std::thread &t : children)
    {
        t.join();
    }
    EXPECT_EQ(kFirstLogins, waiting) << "every first login waits for the directory's lock";
    for (SubprocessModule::Result &r : results)
    {
        EXPECT_EQ(0, r.exit_code);
        EXPECT_EQ(kOk, r.values["login"]) << "one after the other, each login succeeds";
    }
    EXPECT_EQ(kOk, login_of(dev)) << "a further process logs in with what the first stored";
}
