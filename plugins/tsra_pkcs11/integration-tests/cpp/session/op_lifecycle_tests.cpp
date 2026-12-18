// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/// @file op_lifecycle_tests.cpp
///
/// The operation-lifetime rules on the digest entry points (they work in a
/// public session, so they are the cheapest place to pin the module-wide
/// state machine): a bad session handle before anything else, an operation
/// must exist before arguments are judged, every data-call failure terminates
/// the operation, a one-shot and a multi-part operation cannot be mixed, and
/// the v3.0 cancels (a NULL mechanism, C_SessionCancel) end an operation. One
/// case checks the known answers of the four digest mechanisms (SHA-1,
/// SHA-256, SHA-384, SHA-512) through both paths; the internal hashes are
/// unit-tested in tests/digest_kat_test.c.

#include <algorithm>
#include <cstring>
#include <functional>
#include <gtest/gtest.h>
#include <iterator>
#include <string>
#include <vector>

#include "tsra_pkcs11_digest.h"
#include "utils/module.hpp"
#include "vectors/vectors.hpp"

namespace
{

CK_MECHANISM g_sha256 = { CKM_SHA256, nullptr, 0 };
const CK_BYTE g_abc[] = { 'a', 'b', 'c' };
/// SHA-256 of the empty message and of "abc", in the known-answer table below
/// and as bytes for the cases that pin the state machine.
const char kEmptySha256[] = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const char kAbcSha256[] = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const std::vector<CK_BYTE> g_empty_sha256 = vectors::hex(kEmptySha256);
const std::vector<CK_BYTE> g_abc_sha256 = vectors::hex(kAbcSha256);
constexpr CK_ULONG kSha256Len = TSRA_PKCS11_SHA256_DIGEST_LEN;

/// The NIST example messages: empty, "abc" and 448 bits.
const char *const g_kat_messages[] = {
    "",
    "abc",
    "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
};

/// A digest mechanism and its answers to g_kat_messages, in hex.
struct DigestKat
{
    const char *name;
    CK_MECHANISM_TYPE mech;
    const char *digests[std::size(g_kat_messages)];
};

const DigestKat g_kats[] = {
    { "SHA-1",
      CKM_SHA_1,
      { "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "a9993e364706816aba3e25717850c26c9cd0d89d",
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1" } },
    { "SHA-256",
      CKM_SHA256,
      { kEmptySha256,
        kAbcSha256,
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" } },
    { "SHA-384",
      CKM_SHA384,
      { "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da"
        "274edebfe76f65fbd51ad2f14898b95b",
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
        "8086072ba1e7cc2358baeca134c825a7",
        "3391fdddfc8dc7393707a65b1b4709397cf8b1d162af05abfe8f450de5f36bc6"
        "b0455a8520bc4e6f5fe95b1fe3c8452b" } },
    { "SHA-512",
      CKM_SHA512,
      { "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
        "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c335"
        "96fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445" } },
};

} // namespace

class op_lifecycle : public PublicSession
{
  protected:
    CK_BYTE_PTR abc()
    {
        return const_cast<CK_BYTE_PTR>(g_abc);
    }
};

TEST_F(op_lifecycle, one_shot_and_multi_part_digests_agree_with_the_known_answer)
{
    constexpr size_t kPart = 10;
    for (const DigestKat &kat : g_kats)
    {
        CK_MECHANISM mech = { kat.mech, nullptr, 0 };
        for (size_t i = 0; i < std::size(g_kat_messages); i++)
        {
            SCOPED_TRACE(::testing::Message() << kat.name << " of message " << i);
            std::string msg = g_kat_messages[i];
            CK_BYTE_PTR data = reinterpret_cast<CK_BYTE_PTR>(msg.data());
            const std::vector<CK_BYTE> want = vectors::hex(kat.digests[i]);
            std::vector<CK_BYTE> one(TSRA_PKCS11_DIGEST_MAX_LEN), multi(TSRA_PKCS11_DIGEST_MAX_LEN);

            CK_ULONG len = one.size();
            ASSERT_CKR_OK(p11()->C_DigestInit(s_, &mech));
            ASSERT_CKR_OK(p11()->C_Digest(s_, data, msg.size(), one.data(), &len));
            one.resize(len);

            ASSERT_CKR_OK(p11()->C_DigestInit(s_, &mech));
            for (size_t off = 0; off < msg.size(); off += kPart)
            {
                ASSERT_CKR_OK(
                    p11()->C_DigestUpdate(s_, data + off, std::min(kPart, msg.size() - off))
                );
            }
            len = multi.size();
            ASSERT_CKR_OK(p11()->C_DigestFinal(s_, multi.data(), &len));
            multi.resize(len);

            EXPECT_EQ(want, one) << "C_Digest";
            EXPECT_EQ(want, multi) << "C_DigestUpdate in parts of 10 bytes, then C_DigestFinal";
        }
    }
}

TEST_F(op_lifecycle, init_reports_the_session_handle_first)
{
    EXPECT_CKR(CKR_SESSION_HANDLE_INVALID, p11()->C_DigestInit(kInvalidSession, &g_sha256));
    EXPECT_CKR(CKR_SESSION_HANDLE_INVALID, p11()->C_DigestInit(kInvalidSession, nullptr));
}

TEST_F(op_lifecycle, null_mechanism_cancels_the_active_digest)
{
    EXPECT_CKR_OK(p11()->C_DigestInit(s_, nullptr)) << "nothing active: nothing to cancel";

    CK_BYTE buf[64];
    CK_ULONG len = sizeof(buf);
    ASSERT_CKR_OK(p11()->C_DigestInit(s_, &g_sha256));
    ASSERT_CKR_OK(p11()->C_DigestUpdate(s_, abc(), 3));
    EXPECT_CKR_OK(p11()->C_DigestInit(s_, nullptr));
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_DigestFinal(s_, buf, &len));

    // A fresh operation starts clean: nothing of the cancelled one remains.
    ASSERT_CKR_OK(p11()->C_DigestInit(s_, &g_sha256));
    ASSERT_CKR_OK(p11()->C_Digest(s_, abc(), 3, buf, &len));
    EXPECT_EQ(0, std::memcmp(buf, g_abc_sha256.data(), g_abc_sha256.size()));
}

TEST_F(op_lifecycle, session_cancel_ends_only_the_named_operations)
{
    ASSERT_NE(nullptr, p11_3());
    CK_BYTE buf[64];
    CK_ULONG len = 0;
    ASSERT_CKR_OK(p11()->C_DigestInit(s_, &g_sha256));
    EXPECT_CKR_OK(p11_3()->C_SessionCancel(s_, 0)) << "no flags: nothing changes";
    EXPECT_CKR_OK(p11_3()->C_SessionCancel(s_, CKF_ENCRYPT | CKF_FIND_OBJECTS | CKF_SIGN))
        << "flags of operations that are not active are ignored";
    EXPECT_CKR_OK(p11()->C_Digest(s_, abc(), 3, nullptr, &len)) << "the digest is still active";
    EXPECT_CKR_OK(p11_3()->C_SessionCancel(s_, CKF_DIGEST | CKF_DECRYPT));
    len = sizeof(buf);
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_Digest(s_, abc(), 3, buf, &len));

    ASSERT_CKR_OK(p11()->C_FindObjectsInit(s_, nullptr, 0));
    EXPECT_CKR_OK(p11_3()->C_SessionCancel(s_, CKF_FIND_OBJECTS));
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_FindObjectsFinal(s_));

    EXPECT_CKR(CKR_SESSION_HANDLE_INVALID, p11_3()->C_SessionCancel(kInvalidSession, CKF_DIGEST));
}

TEST_F(op_lifecycle, data_calls_need_an_operation_before_arguments_are_judged)
{
    // With no operation there is nothing to terminate, so even a NULL length
    // pointer is answered with CKR_OPERATION_NOT_INITIALIZED.
    CK_BYTE buf[64];
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_Digest(s_, abc(), 3, buf, nullptr));
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_DigestFinal(s_, buf, nullptr));
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_DigestUpdate(s_, nullptr, 5));
    // But a bad handle still wins over everything.
    EXPECT_CKR(
        CKR_SESSION_HANDLE_INVALID,
        p11()->C_Digest(kInvalidSession, abc(), 3, buf, nullptr)
    );
}

TEST_F(op_lifecycle, data_calls_on_an_unknown_session_leave_the_active_digest_alone)
{
    CK_BYTE buf[TSRA_PKCS11_DIGEST_MAX_LEN];
    CK_ULONG len = sizeof(buf);
    ASSERT_CKR_OK(p11()->C_DigestInit(s_, &g_sha256));
    const char *why = "the session is looked up before the operation";
    EXPECT_CKR(CKR_SESSION_HANDLE_INVALID, p11()->C_DigestUpdate(kInvalidSession, abc(), 3)) << why;
    EXPECT_CKR(CKR_SESSION_HANDLE_INVALID, p11()->C_DigestFinal(kInvalidSession, buf, &len)) << why;
    EXPECT_CKR(CKR_SESSION_HANDLE_INVALID, p11()->C_Digest(kInvalidSession, abc(), 3, buf, &len))
        << why;
    len = sizeof(buf);
    ASSERT_CKR_OK(p11()->C_Digest(s_, abc(), 3, buf, &len)) << "the session's digest is untouched";
    EXPECT_EQ(0, std::memcmp(buf, g_abc_sha256.data(), g_abc_sha256.size()))
        << "and absorbed only its own data";
}

TEST_F(op_lifecycle, bad_arguments_terminate_the_digest_operation)
{
    CK_BYTE buf[64];
    CK_ULONG len = sizeof(buf);

    ASSERT_CKR_OK(p11()->C_DigestInit(s_, &g_sha256));
    EXPECT_CKR(CKR_ARGUMENTS_BAD, p11()->C_Digest(s_, abc(), 3, buf, nullptr));
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_Digest(s_, abc(), 3, buf, &len));

    ASSERT_CKR_OK(p11()->C_DigestInit(s_, &g_sha256));
    EXPECT_CKR(CKR_ARGUMENTS_BAD, p11()->C_Digest(s_, nullptr, 3, buf, &len));
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_Digest(s_, abc(), 3, buf, &len));

    ASSERT_CKR_OK(p11()->C_DigestInit(s_, &g_sha256));
    EXPECT_CKR(CKR_ARGUMENTS_BAD, p11()->C_DigestFinal(s_, buf, nullptr));
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_DigestFinal(s_, buf, &len));

    ASSERT_CKR_OK(p11()->C_DigestInit(s_, &g_sha256));
    EXPECT_CKR(CKR_ARGUMENTS_BAD, p11()->C_DigestUpdate(s_, nullptr, 5));
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_DigestFinal(s_, buf, &len));
}

TEST_F(op_lifecycle, sizing_probe_and_too_small_buffer_keep_the_operation)
{
    constexpr CK_BYTE kUnwritten = 0xAB;
    const struct
    {
        const char *call;
        bool update_first;
        std::function<CK_RV(CK_BYTE_PTR, CK_ULONG_PTR)> finish;
    } rows[] = {
        { "C_Digest",
          false,
          [this](CK_BYTE_PTR out, CK_ULONG_PTR len) {
              return p11()->C_Digest(s_, abc(), 3, out, len);
          } },
        { "C_DigestFinal",
          true,
          [this](CK_BYTE_PTR out, CK_ULONG_PTR len) {
              return p11()->C_DigestFinal(s_, out, len);
          } },
    };
    for (const auto &row : rows)
    {
        SCOPED_TRACE(row.call);
        CK_BYTE buf[TSRA_PKCS11_DIGEST_MAX_LEN];
        std::memset(buf, kUnwritten, sizeof(buf));
        CK_ULONG len = 0;
        ASSERT_CKR_OK(p11()->C_DigestInit(s_, &g_sha256));
        if (row.update_first)
        {
            ASSERT_CKR_OK(p11()->C_DigestUpdate(s_, abc(), 3));
        }
        EXPECT_CKR_OK(row.finish(nullptr, &len)) << "a sizing probe";
        EXPECT_EQ(kSha256Len, len) << "the probe learns the length";
        len = kSha256Len - 1;
        EXPECT_CKR(CKR_BUFFER_TOO_SMALL, row.finish(buf, &len)) << "one byte short";
        EXPECT_EQ(kSha256Len, len) << "a too small buffer learns the length";
        EXPECT_EQ(
            std::vector<CK_BYTE>(sizeof(buf), kUnwritten),
            std::vector<CK_BYTE>(std::begin(buf), std::end(buf))
        ) << "a too small buffer is not written, not even its first bytes";
        len = sizeof(buf);
        EXPECT_CKR_OK(row.finish(buf, &len)) << "a large enough buffer finishes the operation";
        EXPECT_EQ(0, std::memcmp(buf, g_abc_sha256.data(), g_abc_sha256.size()))
            << "the data was absorbed exactly once";
        EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, row.finish(buf, &len)) << "the operation ended";
    }
}

TEST_F(op_lifecycle, one_shot_after_update_is_operation_active_and_terminates)
{
    CK_BYTE buf[64];
    CK_ULONG len = 0;
    ASSERT_CKR_OK(p11()->C_DigestInit(s_, &g_sha256));
    ASSERT_CKR_OK(p11()->C_DigestUpdate(s_, abc(), 1));
    EXPECT_CKR_OK(p11()->C_DigestFinal(s_, nullptr, &len)) << "a final sizing probe is fine";
    EXPECT_EQ(32u, len);
    len = sizeof(buf);
    EXPECT_CKR(CKR_OPERATION_ACTIVE, p11()->C_Digest(s_, abc() + 1, 2, buf, &len));
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_DigestFinal(s_, buf, &len));
}

TEST_F(op_lifecycle, multi_part_after_one_shot_probe_is_operation_active_and_terminates)
{
    CK_BYTE buf[64];
    CK_ULONG len = 0;
    ASSERT_CKR_OK(p11()->C_DigestInit(s_, &g_sha256));
    EXPECT_CKR_OK(p11()->C_Digest(s_, abc(), 3, nullptr, &len));
    len = sizeof(buf);
    EXPECT_CKR(CKR_OPERATION_ACTIVE, p11()->C_DigestFinal(s_, buf, &len));
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_Digest(s_, abc(), 3, buf, &len));

    ASSERT_CKR_OK(p11()->C_DigestInit(s_, &g_sha256));
    EXPECT_CKR_OK(p11()->C_Digest(s_, abc(), 3, nullptr, &len));
    EXPECT_CKR(CKR_OPERATION_ACTIVE, p11()->C_DigestUpdate(s_, abc(), 3));
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_DigestFinal(s_, buf, &len));
}

TEST_F(op_lifecycle, final_right_after_init_is_the_zero_part_case)
{
    CK_BYTE buf[64];
    CK_ULONG len = sizeof(buf);
    ASSERT_CKR_OK(p11()->C_DigestInit(s_, &g_sha256));
    EXPECT_CKR_OK(p11()->C_DigestFinal(s_, buf, &len));
    EXPECT_EQ(32u, len);
    EXPECT_EQ(0, std::memcmp(buf, g_empty_sha256.data(), g_empty_sha256.size()));
}

TEST_F(op_lifecycle, zero_length_update_absorbs_nothing)
{
    CK_BYTE buf[TSRA_PKCS11_DIGEST_MAX_LEN];
    CK_ULONG len = sizeof(buf);
    ASSERT_CKR_OK(p11()->C_DigestInit(s_, &g_sha256));
    EXPECT_CKR_OK(p11()->C_DigestUpdate(s_, abc(), 0)) << "an empty part is a part";
    EXPECT_CKR_OK(p11()->C_DigestFinal(s_, buf, &len)) << "the operation finishes";
    EXPECT_EQ(kSha256Len, len) << "the SHA-256 length";
    EXPECT_EQ(0, std::memcmp(buf, g_empty_sha256.data(), g_empty_sha256.size()))
        << "the digest of the empty message";
}

TEST_F(op_lifecycle, a_second_init_is_operation_active)
{
    ASSERT_CKR_OK(p11()->C_DigestInit(s_, &g_sha256));
    EXPECT_CKR(CKR_OPERATION_ACTIVE, p11()->C_DigestInit(s_, &g_sha256));
    CK_MECHANISM md5 = { CKM_MD5, nullptr, 0 };
    EXPECT_CKR(CKR_OPERATION_ACTIVE, p11()->C_DigestInit(s_, &md5))
        << "the active operation is reported before the mechanism is judged";
}

TEST_F(op_lifecycle, unsupported_digest_mechanism_is_invalid)
{
    CK_MECHANISM md5 = { CKM_MD5, nullptr, 0 };
    EXPECT_CKR(CKR_MECHANISM_INVALID, p11()->C_DigestInit(s_, &md5));
    CK_BYTE param = 0;
    CK_MECHANISM with_param = { CKM_SHA256, &param, 1 };
    EXPECT_CKR(CKR_MECHANISM_PARAM_INVALID, p11()->C_DigestInit(s_, &with_param));
}
