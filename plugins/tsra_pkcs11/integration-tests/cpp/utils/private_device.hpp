// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

/// PrivateDevice: a simulator of its own (PrivateSimulator) with a file object
/// store of its own, for cases whose processes share one device and one token
/// while the rest of the suite shares another. The parent case starts it and
/// runs the work in children (SubprocessModule); a token key made in one child
/// is found by label in the next. The recovery material lives in the
/// simulator's own resiliency directory.

#include <algorithm>
#include <chrono>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <iterator>
#include <string>
#include <sys/stat.h>
#include <vector>

#include "utils/aes_helpers.hpp"
#include "utils/deadline.hpp"
#include "utils/module.hpp"
#include "utils/sock_server.hpp"
#include "utils/subprocess.hpp"

/// The first statement of a case that needs a PrivateDevice: skipped on
/// hardware. On the emulator a run without a server binary to start fails it
/// rather than skipping it: ctest counts a skip as a pass, and these cases
/// are the suite's only proof of the recovery.
#define NEEDS_PRIVATE_DEVICE()                                                                     \
    do                                                                                             \
    {                                                                                              \
        EMU_ONLY("needs a simulator of its own, which it resets or provisions afresh");            \
        ASSERT_FALSE(PrivateSimulator::server_bin().empty())                                       \
            << "needs a fresh simulator: set server_bin in TSRA_TEST_ARGS";                        \
    } while (0)

class PrivateDevice
{
  public:
    PrivateDevice()
    {
        std::string tmpl =
            (std::filesystem::temp_directory_path() / "tsra-pkcs11-private-store.XXXXXX");
        if (mkdtemp(tmpl.data()) != nullptr)
        {
            root_ = tmpl;
        }
    }

    ~PrivateDevice()
    {
        if (!root_.empty())
        {
            std::error_code ec;
            std::filesystem::remove_all(root_, ec); // a leftover is only clutter
        }
    }

    PrivateDevice(const PrivateDevice &) = delete;
    PrivateDevice &operator=(const PrivateDevice &) = delete;

    /// Whether the simulator is up and the store root exists.
    bool ok() const
    {
        return sim_.ok() && !root_.empty();
    }

    /// The environment that points a child at this device and its store.
    std::vector<std::string> env() const
    {
        std::vector<std::string> e = sim_.env();
        e.push_back("TSRA_PKCS11_PERSIST=1");
        e.push_back("TSRA_PKCS11_STORE_DIR=" + root_ + "/store");
        return e;
    }

    /// The simulator's recovery directory.
    const std::string &resiliency_dir() const
    {
        return sim_.resiliency_dir();
    }

    /// Run `test_case` in a child on this device, with `extra` environment
    /// entries, and expect it to have run and passed by `deadline`.
    SubprocessModule::Result run(
        const std::string &test_case,
        const std::vector<std::string> &extra = {},
        std::chrono::seconds deadline = kHangDeadline
    ) const
    {
        std::vector<std::string> e = env();
        e.insert(e.end(), extra.begin(), extra.end());
        SubprocessModule::Result child = SubprocessModule::run(test_case, e, deadline);
        EXPECT_EQ("1", child.values["ran"]) << test_case << " did not run";
        EXPECT_EQ(0, child.exit_code) << test_case << " failed, its output is above";
        return child;
    }

  private:
    PrivateSimulator sim_;
    std::string root_;
};

/// A whole parent case: start a PrivateDevice and run a child on it with the
/// arguments of PrivateDevice::run (the child case first), expecting it to
/// have run and passed.
#define RUN_ON_PRIVATE_DEVICE(...)                                                                 \
    do                                                                                             \
    {                                                                                              \
        NEEDS_PRIVATE_DEVICE();                                                                    \
        PrivateDevice dev;                                                                         \
        ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();             \
        dev.run(__VA_ARGS__);                                                                      \
    } while (0)

/// The label of the token key the children of a case share.
constexpr const char *kSharedKeyLabel = "shared-token-key";

/// The IV bytes of the shared key's ciphertext: any fixed value.
constexpr CK_BYTE kSharedIvFill = 0x5A;

/// A recovery that fails has gone through the SDK's retries: five backoffs
/// from 400 ms (api/lib/src/resiliency.rs), so well over this, with no upper
/// bound asserted.
constexpr auto kRetriesAtLeast = std::chrono::seconds(5);

/// A child that waits out the SDK's retries: about 13 s come on top of the
/// work the hang guard bounds, so it gets twice that.
constexpr auto kRecoveryDeadline = 2 * kHangDeadline;

/// How many processes wait for the flock of `path`: /proc/locks lists each
/// waiter as a "-> FLOCK" line ending in the file's inode number.
inline size_t flock_waiters(const std::string &path)
{
    struct stat st = {};
    if (stat(path.c_str(), &st) != 0)
    {
        return 0;
    }
    const std::string inode = ":" + std::to_string(st.st_ino) + " ";
    std::ifstream locks("/proc/locks");
    size_t n = 0;
    for (std::string line; std::getline(locks, line);)
    {
        n +=
            ((line.find("-> FLOCK") != std::string::npos) && (line.find(inode) != std::string::npos)
            );
    }
    return n;
}

/// A file of the recovery directory `dir` as bytes; empty when missing.
inline std::vector<unsigned char> read_file(const std::string &dir, const char *name)
{
    std::ifstream in(dir + "/" + name, std::ios::binary);
    return std::vector<unsigned char>(
        (std::istreambuf_iterator<char>(in)),
        std::istreambuf_iterator<char>()
    );
}

/// Write `bytes` to the file `name` of `dir`, owner-only, replacing it.
inline bool write_file(
    const std::string &dir,
    const char *name,
    const std::vector<unsigned char> &bytes
)
{
    std::string path = dir + "/" + name;
    std::remove(path.c_str());
    std::ofstream out(path, std::ios::binary);
    out.write(
        reinterpret_cast<const char *>(bytes.data()),
        static_cast<std::streamsize>(bytes.size())
    );
    out.close();
    return out.good() && (std::filesystem::exists(path)) && (chmod(path.c_str(), 0600) == 0);
}

/// The SDK's restore epoch in `dir` (a u64, little endian), or 0 when none
/// is stored. Of a damaged, longer file only the first eight bytes count.
inline uint64_t stored_epoch(const std::string &dir)
{
    std::vector<unsigned char> b = read_file(dir, "tsra_epoch");
    uint64_t epoch = 0;
    for (size_t i = 0; i < std::min(b.size(), sizeof(epoch)); i++)
    {
        epoch |= static_cast<uint64_t>(b[i]) << (CHAR_BIT * i);
    }
    return epoch;
}

/// The shared token key's handle in `key`, found by label; ASSERTs, so call
/// it through ASSERT_NO_FATAL_FAILURE.
inline void find_shared_key(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE &key)
{
    CK_ATTRIBUTE by_label = { CKA_LABEL,
                              const_cast<char *>(kSharedKeyLabel),
                              static_cast<CK_ULONG>(std::strlen(kSharedKeyLabel)) };
    CK_ULONG n = 0;
    key = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(p11()->C_FindObjectsInit(s, &by_label, 1));
    ASSERT_CKR_OK(p11()->C_FindObjects(s, &key, 1, &n));
    ASSERT_CKR_OK(p11()->C_FindObjectsFinal(s));
    ASSERT_EQ(1u, n) << "the shared token key is found";
}

/// The shared token key's AES-CBC encryption of a fixed message, as hex.
/// The key is found by label; ASSERTs, so call it through
/// ASSERT_NO_FATAL_FAILURE.
inline void shared_key_ciphertext(CK_SESSION_HANDLE s, std::string &hex)
{
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    ASSERT_NO_FATAL_FAILURE(find_shared_key(s, key));
    CK_BYTE iv[kAesBlock];
    std::memset(iv, kSharedIvFill, sizeof(iv));
    CK_MECHANISM cbc = { CKM_AES_CBC, iv, sizeof(iv) };
    std::vector<CK_BYTE> out;
    ASSERT_CKR_OK(crypt_oneshot(s, true, &cbc, key, pattern(2 * kAesBlock), out))
        << "the shared token key encrypts";
    ASSERT_FALSE(out.empty());
    hex.clear();
    for (CK_BYTE b : out)
    {
        char two[3];
        std::snprintf(two, sizeof(two), "%02x", b);
        hex += two;
    }
}

/// Make the shared token key through the logged-in session `s` and return
/// its ciphertext; ASSERTs.
inline void make_shared_key(CK_SESSION_HANDLE s, std::string &hex)
{
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(gen_family_key(s, CKM_AES_CBC, CK_TRUE, CK_TRUE, kSharedKeyLabel, &key));
    ASSERT_NO_FATAL_FAILURE(shared_key_ciphertext(s, hex));
}
