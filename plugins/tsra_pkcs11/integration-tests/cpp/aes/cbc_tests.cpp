// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/// @file cbc_tests.cpp
///
/// One-shot C_Encrypt / C_Decrypt with CKM_AES_CBC and CKM_AES_CBC_PAD through
/// the module ABI: round trips, the two-call sizing discipline, the
/// operation-lifetime rules (what keeps an operation alive and what terminates
/// it), init precedence, usage enforcement, and that a logout tears active
/// cipher state down. Every case starts from a fresh AES-256 key.

#include <algorithm>
#include <cstring>
#include <gtest/gtest.h>
#include <vector>

#include "utils/aes_helpers.hpp"
#include "utils/leak_gate.hpp"
#include "utils/module.hpp"
#include "utils/surviving_key.hpp"

class aes_cbc : public UserSession
{
  protected:
    void SetUp() override
    {
        UserSession::SetUp();
        if (HasFatalFailure())
        {
            return;
        }
        ASSERT_CKR_OK(gen_aes_key(s_, 32, CK_TRUE, CK_TRUE, "cbc-fixture", &key_));
        std::memset(iv_, 0xA5, sizeof(iv_));
        pad_ = { CKM_AES_CBC_PAD, iv_, sizeof(iv_) };
        raw_ = { CKM_AES_CBC, iv_, sizeof(iv_) };
        plain_.resize(40);
        for (size_t i = 0; i < plain_.size(); i++)
        {
            plain_[i] = static_cast<CK_BYTE>(i);
        }
    }

    /// Encrypt `plain_` with CBC-PAD into `ct` (48 bytes). ASSERTs on failure,
    /// so call it as ASSERT_NO_FATAL_FAILURE(encrypt_plain_pad(ct)).
    void encrypt_plain_pad(std::vector<CK_BYTE> &ct)
    {
        ASSERT_CKR_OK(crypt_oneshot(s_, true, &pad_, key_, plain_, ct));
        ASSERT_EQ(48u, ct.size());
    }

    CK_OBJECT_HANDLE key_ = 0;
    CK_BYTE iv_[kAesBlock];
    CK_MECHANISM pad_{};
    CK_MECHANISM raw_{};
    std::vector<CK_BYTE> plain_;
};

// ---------------------------------------------------------------------------
// Round trips and sizing
// ---------------------------------------------------------------------------

TEST_F(aes_cbc, cbc_pad_roundtrip_with_two_call_sizing)
{
    ASSERT_CKR_OK(p11()->C_EncryptInit(s_, &pad_, key_));
    EXPECT_CKR(CKR_OPERATION_ACTIVE, p11()->C_EncryptInit(s_, &pad_, key_));

    CK_ULONG need = 0;
    ASSERT_CKR_OK(p11()->C_Encrypt(s_, plain_.data(), 40, nullptr, &need));
    EXPECT_EQ(48u, need) << "40 bytes -> 3 padded blocks";

    CK_BYTE ct[64];
    CK_ULONG small = 16;
    EXPECT_CKR(CKR_BUFFER_TOO_SMALL, p11()->C_Encrypt(s_, plain_.data(), 40, ct, &small));
    EXPECT_EQ(48u, small) << "the required length is reported";

    CK_ULONG len = sizeof(ct);
    ASSERT_CKR_OK(p11()->C_Encrypt(s_, plain_.data(), 40, ct, &len))
        << "the probe and the too-small call kept the operation alive";
    EXPECT_EQ(48u, len);
    EXPECT_NE(0, std::memcmp(ct, plain_.data(), 16));
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_Encrypt(s_, plain_.data(), 40, ct, &len))
        << "completion terminated the operation";

    std::vector<CK_BYTE> back;
    ASSERT_CKR_OK(crypt_oneshot(s_, false, &pad_, key_, std::vector<CK_BYTE>(ct, ct + len), back));
    EXPECT_EQ(plain_, back);
}

TEST_F(aes_cbc, cbc_pad_adds_a_full_block_for_aligned_input)
{
    std::vector<CK_BYTE> two_blocks(plain_.begin(), plain_.begin() + 32);
    std::vector<CK_BYTE> ct, back;
    ASSERT_CKR_OK(crypt_oneshot(s_, true, &pad_, key_, two_blocks, ct));
    EXPECT_EQ(48u, ct.size());
    ASSERT_CKR_OK(crypt_oneshot(s_, false, &pad_, key_, ct, back));
    EXPECT_EQ(two_blocks, back);
}

TEST_F(aes_cbc, raw_cbc_roundtrip)
{
    std::vector<CK_BYTE> two_blocks(plain_.begin(), plain_.begin() + 32);
    std::vector<CK_BYTE> ct, back;
    ASSERT_CKR_OK(crypt_oneshot(s_, true, &raw_, key_, two_blocks, ct));
    EXPECT_EQ(32u, ct.size());
    ASSERT_CKR_OK(crypt_oneshot(s_, false, &raw_, key_, ct, back));
    EXPECT_EQ(two_blocks, back);
}

TEST_F(aes_cbc, raw_cbc_of_the_empty_message_is_empty)
{
    // Zero bytes are a whole number of blocks. The SDK refuses an unpadded call
    // over no data, so the module answers it without the device.
    for (bool encrypt : { true, false })
    {
        SCOPED_TRACE(encrypt ? "encrypt" : "decrypt");
        ASSERT_CKR_OK(
            encrypt ? p11()->C_EncryptInit(s_, &raw_, key_) : p11()->C_DecryptInit(s_, &raw_, key_)
        );
        CK_ULONG need = kAesBlock;
        ASSERT_CKR_OK(
            encrypt ? p11()->C_Encrypt(s_, nullptr, 0, nullptr, &need)
                    : p11()->C_Decrypt(s_, nullptr, 0, nullptr, &need)
        );
        EXPECT_EQ(0u, need);
        CK_BYTE out[kAesBlock];
        CK_ULONG len = sizeof(out);
        ASSERT_CKR_OK(
            encrypt ? p11()->C_Encrypt(s_, nullptr, 0, out, &len)
                    : p11()->C_Decrypt(s_, nullptr, 0, out, &len)
        );
        EXPECT_EQ(0u, len);
        EXPECT_CKR(
            CKR_OPERATION_NOT_INITIALIZED,
            encrypt ? p11()->C_Encrypt(s_, nullptr, 0, out, &len)
                    : p11()->C_Decrypt(s_, nullptr, 0, out, &len)
        ) << "the call completed the operation";
    }
}

TEST_F(aes_cbc, a_one_mib_message_round_trips_in_one_call)
{
    // CBC has no length limit of its own (XTS has 8 KiB), so a long message
    // goes through one C_Encrypt and comes back whole.
    constexpr size_t kOneMib = 1024 * 1024;
    std::vector<CK_BYTE> big = pattern(kOneMib);
    std::vector<CK_BYTE> ct, back;
    ASSERT_CKR_OK(crypt_oneshot(s_, true, &raw_, key_, big, ct));
    EXPECT_EQ(big.size(), ct.size()) << "raw CBC adds nothing";
    EXPECT_NE(big, ct) << "the ciphertext differs from the plaintext";
    ASSERT_CKR_OK(crypt_oneshot(s_, false, &raw_, key_, ct, back));
    EXPECT_EQ(big, back);
}

TEST_F(aes_cbc, same_input_same_iv_gives_same_ciphertext)
{
    // The IV seed is re-applied on every call, so probing and retrying never
    // drift the chain.
    std::vector<CK_BYTE> a, b;
    ASSERT_CKR_OK(crypt_oneshot(s_, true, &pad_, key_, plain_, a));
    ASSERT_CKR_OK(crypt_oneshot(s_, true, &pad_, key_, plain_, b));
    EXPECT_EQ(a, b);
}

TEST_F(aes_cbc, in_place_matches_the_out_of_place_result)
{
    // Nothing stops an application from passing one buffer as both pData and
    // pEncryptedData. The binding stages the input when the ranges overlap, so
    // the answer has to be the one the out-of-place call gives.
    std::vector<CK_BYTE> ref;
    ASSERT_NO_FATAL_FAILURE(encrypt_plain_pad(ref));

    std::vector<CK_BYTE> buf(48, 0);
    std::copy(plain_.begin(), plain_.end(), buf.begin());
    CK_ULONG len = static_cast<CK_ULONG>(buf.size());
    ASSERT_CKR_OK(p11()->C_EncryptInit(s_, &pad_, key_));
    ASSERT_CKR_OK(p11()->C_Encrypt(s_, buf.data(), 40, buf.data(), &len));
    ASSERT_EQ(48u, len);
    EXPECT_EQ(ref, buf);

    len = static_cast<CK_ULONG>(buf.size());
    ASSERT_CKR_OK(p11()->C_DecryptInit(s_, &pad_, key_));
    ASSERT_CKR_OK(p11()->C_Decrypt(s_, buf.data(), 48, buf.data(), &len));
    ASSERT_EQ(40u, len);
    buf.resize(len);
    EXPECT_EQ(plain_, buf);
}

TEST_F(aes_cbc, output_overlapping_the_tail_of_the_input_is_correct)
{
    // The other overlap: the buffers share bytes without sharing a start.
    std::vector<CK_BYTE> ref;
    ASSERT_NO_FATAL_FAILURE(encrypt_plain_pad(ref));

    std::vector<CK_BYTE> buf(56, 0);
    std::copy(plain_.begin(), plain_.end(), buf.begin());
    CK_ULONG len = 48;
    ASSERT_CKR_OK(p11()->C_EncryptInit(s_, &pad_, key_));
    ASSERT_CKR_OK(p11()->C_Encrypt(s_, buf.data(), 40, buf.data() + 8, &len));
    ASSERT_EQ(48u, len);
    EXPECT_TRUE(std::equal(ref.begin(), ref.end(), buf.begin() + 8));
}

// ---------------------------------------------------------------------------
// Failures that terminate the operation
// ---------------------------------------------------------------------------

TEST_F(aes_cbc, bad_padding_is_invalid_ciphertext_and_wipes_the_output)
{
    // Build ciphertexts whose LAST plaintext block cannot be valid PKCS#7 by
    // raw-CBC-encrypting 48 bytes with a chosen tail, then decrypt them as
    // CBC-PAD. Deterministic — flipping random ciphertext bytes instead yields
    // valid padding about 0.4% of the time.
    struct
    {
        std::vector<CK_BYTE> tail;
        const char *why;
    } cases[] = {
        { { 0x00 }, "pad byte 0 (valid range is 1..16)" },
        { { 0x11 }, "pad byte 17 (longer than a block)" },
        { { 0x01, 0x02 }, "pad byte 2 but the byte before it is not 2" },
    };
    for (const auto &c : cases)
    {
        std::vector<CK_BYTE> bad_plain(48, 0x42);
        std::copy(c.tail.begin(), c.tail.end(), bad_plain.end() - c.tail.size());
        std::vector<CK_BYTE> ct;
        ASSERT_CKR_OK(crypt_oneshot(s_, true, &raw_, key_, bad_plain, ct)) << c.why;
        ASSERT_EQ(48u, ct.size());

        CK_BYTE out[64];
        std::memset(out, 0xEE, sizeof(out));
        CK_ULONG len = sizeof(out);
        ASSERT_CKR_OK(p11()->C_DecryptInit(s_, &pad_, key_));
        EXPECT_CKR(CKR_ENCRYPTED_DATA_INVALID, p11()->C_Decrypt(s_, ct.data(), 48, out, &len))
            << c.why;
        EXPECT_EQ(0u, len);
        // The device wrote the raw blocks before the padding was rejected; the
        // module must not hand them back behind a zero length.
        for (size_t i = 0; i < 48; i++)
        {
            ASSERT_EQ(0, out[i]) << "byte " << i << " of the output buffer was not wiped";
        }
        EXPECT_EQ(0xEE, out[48]) << "bytes beyond the required length are untouched";
        CK_ULONG need = 0;
        EXPECT_CKR(
            CKR_OPERATION_NOT_INITIALIZED,
            p11()->C_Decrypt(s_, ct.data(), 48, nullptr, &need)
        ) << "the padding error terminated the operation";
    }
}

TEST_F(aes_cbc, corrupt_ciphertext_never_yields_the_plaintext)
{
    // Random corruption may or may not survive the padding check; either way
    // the original plaintext must not come back and the operation must end.
    std::vector<CK_BYTE> ct;
    ASSERT_NO_FATAL_FAILURE(encrypt_plain_pad(ct));
    ct.back() ^= 0xFF;
    ct.front() ^= 0xFF;
    std::vector<CK_BYTE> back;
    CK_RV rv = crypt_oneshot(s_, false, &pad_, key_, ct, back);
    EXPECT_TRUE((rv == CKR_ENCRYPTED_DATA_INVALID) || (rv == CKR_OK)) << Ckr{ rv };
    EXPECT_NE(plain_, back);
    CK_ULONG need = 0;
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_Decrypt(s_, ct.data(), 48, nullptr, &need));
}

TEST_F(aes_cbc, raw_cbc_rejects_a_partial_block_and_terminates)
{
    ASSERT_CKR_OK(p11()->C_EncryptInit(s_, &raw_, key_));
    CK_ULONG need = 0;
    EXPECT_CKR(CKR_DATA_LEN_RANGE, p11()->C_Encrypt(s_, plain_.data(), 30, nullptr, &need));
    EXPECT_CKR(
        CKR_OPERATION_NOT_INITIALIZED,
        p11()->C_Encrypt(s_, plain_.data(), 32, nullptr, &need)
    );
}

TEST_F(aes_cbc, decrypt_rejects_a_partial_block_and_terminates)
{
    std::vector<CK_BYTE> ct;
    ASSERT_NO_FATAL_FAILURE(encrypt_plain_pad(ct));
    CK_ULONG need = 0;
    for (CK_MECHANISM *m : { &pad_, &raw_ })
    {
        ASSERT_CKR_OK(p11()->C_DecryptInit(s_, m, key_));
        EXPECT_CKR(
            CKR_ENCRYPTED_DATA_LEN_RANGE,
            p11()->C_Decrypt(s_, ct.data(), 20, nullptr, &need)
        );
        EXPECT_CKR(
            CKR_OPERATION_NOT_INITIALIZED,
            p11()->C_Decrypt(s_, ct.data(), 48, nullptr, &need)
        );
    }
    // CBC-PAD ciphertext is never empty either.
    ASSERT_CKR_OK(p11()->C_DecryptInit(s_, &pad_, key_));
    EXPECT_CKR(CKR_ENCRYPTED_DATA_LEN_RANGE, p11()->C_Decrypt(s_, ct.data(), 0, nullptr, &need));
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_Decrypt(s_, ct.data(), 48, nullptr, &need));
}

TEST_F(aes_cbc, bad_arguments_terminate_the_operation)
{
    CK_ULONG need = 0;
    CK_BYTE out[64];

    ASSERT_CKR_OK(p11()->C_EncryptInit(s_, &pad_, key_));
    EXPECT_CKR(CKR_ARGUMENTS_BAD, p11()->C_Encrypt(s_, plain_.data(), 40, nullptr, nullptr));
    EXPECT_CKR(
        CKR_OPERATION_NOT_INITIALIZED,
        p11()->C_Encrypt(s_, plain_.data(), 40, nullptr, &need)
    );

    ASSERT_CKR_OK(p11()->C_EncryptInit(s_, &pad_, key_));
    need = sizeof(out);
    EXPECT_CKR(CKR_ARGUMENTS_BAD, p11()->C_Encrypt(s_, nullptr, 16, out, &need));
    EXPECT_CKR(
        CKR_OPERATION_NOT_INITIALIZED,
        p11()->C_Encrypt(s_, plain_.data(), 40, nullptr, &need)
    );

    std::vector<CK_BYTE> ct;
    ASSERT_NO_FATAL_FAILURE(encrypt_plain_pad(ct));
    ASSERT_CKR_OK(p11()->C_DecryptInit(s_, &pad_, key_));
    EXPECT_CKR(CKR_ARGUMENTS_BAD, p11()->C_Decrypt(s_, ct.data(), 48, nullptr, nullptr));
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_Decrypt(s_, ct.data(), 48, nullptr, &need));

    ASSERT_CKR_OK(p11()->C_DecryptInit(s_, &pad_, key_));
    need = sizeof(out);
    EXPECT_CKR(CKR_ARGUMENTS_BAD, p11()->C_Decrypt(s_, nullptr, 48, out, &need))
        << "a length without the ciphertext";
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_Decrypt(s_, ct.data(), 48, nullptr, &need))
        << "the bad argument terminated the decryption";
}

TEST_F(aes_cbc, wrong_session_does_not_touch_the_operation)
{
    ASSERT_CKR_OK(p11()->C_EncryptInit(s_, &pad_, key_));
    CK_ULONG need = 0;
    EXPECT_CKR(
        CKR_SESSION_HANDLE_INVALID,
        p11()->C_Encrypt(kInvalidSession, plain_.data(), 40, nullptr, &need)
    );
    EXPECT_CKR_OK(p11()->C_Encrypt(s_, plain_.data(), 40, nullptr, &need))
        << "the operation on the real session is still alive";
    EXPECT_EQ(48u, need);
}

TEST_F(aes_cbc, wrong_session_does_not_touch_a_decryption)
{
    std::vector<CK_BYTE> ct;
    ASSERT_NO_FATAL_FAILURE(encrypt_plain_pad(ct));
    ASSERT_CKR_OK(p11()->C_DecryptInit(s_, &pad_, key_));
    CK_ULONG need = 0;
    EXPECT_CKR(
        CKR_SESSION_HANDLE_INVALID,
        p11()->C_Decrypt(kInvalidSession, ct.data(), 48, nullptr, &need)
    ) << "a handle no session has";
    std::vector<CK_BYTE> back(48);
    CK_ULONG len = static_cast<CK_ULONG>(back.size());
    ASSERT_CKR_OK(p11()->C_Decrypt(s_, ct.data(), 48, back.data(), &len))
        << "the decryption on the real session is still alive";
    back.resize(len);
    EXPECT_EQ(plain_, back);
}

TEST_F(aes_cbc, data_call_without_init_is_not_initialized)
{
    CK_ULONG need = 0;
    EXPECT_CKR(
        CKR_OPERATION_NOT_INITIALIZED,
        p11()->C_Encrypt(s_, plain_.data(), 16, nullptr, &need)
    );
    EXPECT_CKR(
        CKR_OPERATION_NOT_INITIALIZED,
        p11()->C_Decrypt(s_, plain_.data(), 16, nullptr, &need)
    );
    // A decrypt data call does not satisfy an encrypt operation, and vice versa.
    ASSERT_CKR_OK(p11()->C_EncryptInit(s_, &raw_, key_));
    EXPECT_CKR(
        CKR_OPERATION_NOT_INITIALIZED,
        p11()->C_Decrypt(s_, plain_.data(), 16, nullptr, &need)
    );
    EXPECT_CKR_OK(p11()->C_Encrypt(s_, plain_.data(), 16, nullptr, &need))
        << "the mismatched call left the encrypt operation alone";
}

// ---------------------------------------------------------------------------
// Init precedence and validation
// ---------------------------------------------------------------------------

TEST_F(aes_cbc, init_reports_the_session_handle_first)
{
    EXPECT_CKR(CKR_SESSION_HANDLE_INVALID, p11()->C_EncryptInit(kInvalidSession, &pad_, key_));
    EXPECT_CKR(CKR_SESSION_HANDLE_INVALID, p11()->C_EncryptInit(kInvalidSession, nullptr, key_));
    EXPECT_CKR(
        CKR_SESSION_HANDLE_INVALID,
        p11()->C_DecryptInit(kInvalidSession, nullptr, kInvalidObject)
    );
}

TEST_F(aes_cbc, init_reports_operation_state_then_mechanism)
{
    // An AES mechanism this token does not run.
    CK_MECHANISM ecb = { CKM_AES_ECB, nullptr, 0 };
    EXPECT_CKR(CKR_MECHANISM_INVALID, p11()->C_EncryptInit(s_, &ecb, key_));
    EXPECT_CKR(CKR_MECHANISM_INVALID, p11()->C_DecryptInit(s_, &ecb, key_));

    ASSERT_CKR_OK(p11()->C_EncryptInit(s_, &pad_, key_));
    EXPECT_CKR(CKR_OPERATION_ACTIVE, p11()->C_EncryptInit(s_, &ecb, key_))
        << "an active operation is reported before the mechanism is judged";
    EXPECT_CKR(CKR_OPERATION_ACTIVE, p11()->C_DecryptInit(s_, &pad_, key_));
}

TEST_F(aes_cbc, init_validates_the_iv)
{
    CK_MECHANISM short_iv = { CKM_AES_CBC_PAD, iv_, 12 };
    EXPECT_CKR(CKR_MECHANISM_PARAM_INVALID, p11()->C_EncryptInit(s_, &short_iv, key_));
    CK_MECHANISM no_iv = { CKM_AES_CBC, nullptr, 0 };
    EXPECT_CKR(CKR_MECHANISM_PARAM_INVALID, p11()->C_DecryptInit(s_, &no_iv, key_));
    CK_MECHANISM long_iv = { CKM_AES_CBC, plain_.data(), 32 };
    EXPECT_CKR(CKR_MECHANISM_PARAM_INVALID, p11()->C_EncryptInit(s_, &long_iv, key_));
}

TEST_F(aes_cbc, init_validates_the_key_handle)
{
    EXPECT_CKR(CKR_KEY_HANDLE_INVALID, p11()->C_EncryptInit(s_, &pad_, kInvalidObject));
    EXPECT_CKR(CKR_KEY_HANDLE_INVALID, p11()->C_DecryptInit(s_, &pad_, kInvalidObject));

    // A data object is a valid object handle but backs no key.
    CK_BYTE payload[4] = { 1, 2, 3, 4 };
    CK_OBJECT_CLASS data = CKO_DATA;
    CK_ATTRIBUTE data_tmpl[] = { { CKA_CLASS, &data, sizeof(data) },
                                 { CKA_VALUE, payload, sizeof(payload) } };
    CK_OBJECT_HANDLE data_obj = 0;
    ASSERT_CKR_OK(p11()->C_CreateObject(s_, data_tmpl, 2, &data_obj));
    EXPECT_CKR(CKR_KEY_HANDLE_INVALID, p11()->C_EncryptInit(s_, &pad_, data_obj));
    EXPECT_CKR(CKR_KEY_HANDLE_INVALID, p11()->C_DecryptInit(s_, &raw_, data_obj));
}

TEST_F(aes_cbc, init_requires_login)
{
    ASSERT_CKR_OK(p11()->C_Logout(s_));
    EXPECT_CKR(CKR_USER_NOT_LOGGED_IN, p11()->C_EncryptInit(s_, &pad_, key_));
    EXPECT_CKR(CKR_USER_NOT_LOGGED_IN, p11()->C_DecryptInit(s_, &pad_, key_));
    // Still: a malformed request is reported before the login state.
    CK_MECHANISM short_iv = { CKM_AES_CBC_PAD, iv_, 12 };
    EXPECT_CKR(CKR_MECHANISM_PARAM_INVALID, p11()->C_EncryptInit(s_, &short_iv, key_));
    CK_MECHANISM ecb = { CKM_AES_ECB, nullptr, 0 };
    EXPECT_CKR(CKR_MECHANISM_INVALID, p11()->C_EncryptInit(s_, &ecb, key_));
}

TEST_F(aes_cbc, null_mechanism_cancels_only_its_own_operation)
{
    EXPECT_CKR_OK(p11()->C_EncryptInit(s_, nullptr, key_)) << "nothing active: nothing to cancel";
    EXPECT_CKR_OK(p11()->C_DecryptInit(s_, nullptr, kInvalidObject)) << "the key is not looked at";

    CK_ULONG need = 0;
    ASSERT_CKR_OK(p11()->C_EncryptInit(s_, &pad_, key_));
    EXPECT_CKR_OK(p11()->C_DecryptInit(s_, nullptr, key_));
    EXPECT_CKR_OK(p11()->C_Encrypt(s_, plain_.data(), 40, nullptr, &need))
        << "a decrypt cancel leaves the encrypt operation alone";
    EXPECT_CKR_OK(p11()->C_EncryptInit(s_, nullptr, key_));
    EXPECT_CKR(
        CKR_OPERATION_NOT_INITIALIZED,
        p11()->C_Encrypt(s_, plain_.data(), 40, nullptr, &need)
    );

    // C_SessionCancel releases the cipher state the same way.
    ASSERT_CKR_OK(p11()->C_DecryptInit(s_, &pad_, key_));
    EXPECT_CKR_OK(p11_3()->C_SessionCancel(s_, CKF_DECRYPT));
    EXPECT_CKR(
        CKR_OPERATION_NOT_INITIALIZED,
        p11()->C_Decrypt(s_, plain_.data(), 16, nullptr, &need)
    );

    // Either way the session is free for the next operation.
    std::vector<CK_BYTE> ct;
    ASSERT_NO_FATAL_FAILURE(encrypt_plain_pad(ct));
}

// ---------------------------------------------------------------------------
// Usage policy, wrong key, teardown
// ---------------------------------------------------------------------------

TEST_F(aes_cbc, usage_flags_are_enforced_at_init)
{
    CK_OBJECT_HANDLE dec_only = 0;
    ASSERT_CKR_OK(gen_aes_key(s_, 16, CK_FALSE, CK_TRUE, "dec-only", &dec_only));
    EXPECT_CKR(CKR_KEY_FUNCTION_NOT_PERMITTED, p11()->C_EncryptInit(s_, &pad_, dec_only));
    // Raw CBC decrypts any aligned input (to garbage), so this exercises the
    // permitted direction without tripping over padding.
    std::vector<CK_BYTE> junk(16, 0x11), out;
    EXPECT_CKR_OK(crypt_oneshot(s_, false, &raw_, dec_only, junk, out));
    EXPECT_EQ(16u, out.size());

    CK_OBJECT_HANDLE enc_only = 0;
    ASSERT_CKR_OK(gen_aes_key(s_, 24, CK_TRUE, CK_FALSE, "enc-only", &enc_only));
    EXPECT_CKR(CKR_KEY_FUNCTION_NOT_PERMITTED, p11()->C_DecryptInit(s_, &raw_, enc_only));
    EXPECT_CKR_OK(crypt_oneshot(s_, true, &raw_, enc_only, junk, out));
    EXPECT_EQ(16u, out.size());
}

TEST_F(aes_cbc, wrong_key_never_recovers_the_plaintext)
{
    std::vector<CK_BYTE> ct;
    ASSERT_NO_FATAL_FAILURE(encrypt_plain_pad(ct));
    CK_OBJECT_HANDLE other = 0;
    ASSERT_CKR_OK(gen_aes_key(s_, 32, CK_TRUE, CK_TRUE, "other", &other));
    std::vector<CK_BYTE> back;
    CK_RV rv = crypt_oneshot(s_, false, &pad_, other, ct, back);
    EXPECT_FALSE((rv == CKR_OK) && (back == plain_));
}

TEST_F(aes_cbc, logout_tears_down_the_active_operation)
{
    // A public session key outlives the logout; a private one would not.
    CK_OBJECT_HANDLE pub = 0;
    ASSERT_CKR_OK(gen_family_key(s_, CKM_AES_CBC, CK_FALSE, CK_FALSE, "cbc-public", &pub));
    SurvivingKey survivor(s_, pub, CKM_AES_CBC);
    ASSERT_NO_FATAL_FAILURE(survivor.record());
    ASSERT_CKR_OK(p11()->C_EncryptInit(s_, &pad_, pub));
    ASSERT_CKR_OK(p11()->C_Logout(s_));
    CK_ULONG need = 0;
    EXPECT_CKR(
        CKR_OPERATION_NOT_INITIALIZED,
        p11()->C_Encrypt(s_, plain_.data(), 16, nullptr, &need)
    );
    EXPECT_CKR(CKR_USER_NOT_LOGGED_IN, p11()->C_EncryptInit(s_, &pad_, pub));
    // The key is still the same key after the next login.
    ASSERT_CKR_OK(login_user(s_));
    ASSERT_NO_FATAL_FAILURE(survivor.check("a logout and login"));
}

TEST_F(aes_cbc, every_termination_path_gives_the_device_key_back)
{
    // Raw CBC over a last block of zeros: never valid CBC-PAD.
    std::vector<CK_BYTE> bad_pad;
    ASSERT_CKR_OK(crypt_oneshot(s_, true, &raw_, key_, std::vector<CK_BYTE>(48, 0), bad_pad));
    CK_ULONG need = 0;
    std::vector<CK_BYTE> out;
    std::vector<TerminationPath> paths = {
        { "completion", [&] { ASSERT_CKR_OK(crypt_oneshot(s_, true, &pad_, key_, plain_, out)); } },
        { "multi-part final",
          [&] { ASSERT_CKR_OK(crypt_multipart(s_, true, &pad_, key_, plain_, 16, out)); } },
        { "bad arguments",
          [&] {
              ASSERT_CKR_OK(p11()->C_EncryptInit(s_, &pad_, key_));
              ASSERT_CKR(
                  CKR_ARGUMENTS_BAD,
                  p11()->C_Encrypt(s_, plain_.data(), 40, nullptr, nullptr)
              );
          } },
        { "partial block",
          [&] {
              ASSERT_CKR_OK(p11()->C_EncryptInit(s_, &raw_, key_));
              ASSERT_CKR(
                  CKR_DATA_LEN_RANGE,
                  p11()->C_Encrypt(s_, plain_.data(), 30, nullptr, &need)
              );
          } },
        { "bad padding",
          [&] {
              ASSERT_CKR(
                  CKR_ENCRYPTED_DATA_INVALID,
                  crypt_oneshot(s_, false, &pad_, key_, bad_pad, out)
              );
          } },
        { "session close",
          [&] {
              CK_SESSION_HANDLE other = 0;
              ASSERT_CKR_OK(
                  p11()->C_OpenSession(kSlot, CKF_SERIAL_SESSION, nullptr, nullptr, &other)
              );
              ASSERT_CKR_OK(p11()->C_EncryptInit(other, &pad_, key_));
              ASSERT_CKR_OK(p11()->C_CloseSession(other));
          } },
    };
    // The fresh operation runs on a public key, which outlives the gate's
    // logout and must still be the same key after it.
    CK_OBJECT_HANDLE pub = 0;
    ASSERT_CKR_OK(gen_family_key(s_, CKM_AES_CBC, CK_FALSE, CK_FALSE, "leak-gate", &pub));
    SurvivingKey survivor(s_, pub, CKM_AES_CBC);
    ASSERT_NO_FATAL_FAILURE(survivor.record());
    auto fresh = [&] { return crypt_oneshot(s_, true, &pad_, pub, plain_, out); };
    ASSERT_NO_FATAL_FAILURE(leak_gate(s_, paths, fresh));
    ASSERT_NO_FATAL_FAILURE(survivor.check("the leak gate"));
}

TEST_F(aes_cbc, closing_a_session_with_an_active_operation_is_clean)
{
    CK_SESSION_HANDLE other = 0;
    ASSERT_CKR_OK(
        p11()->C_OpenSession(kSlot, CKF_SERIAL_SESSION | CKF_RW_SESSION, nullptr, nullptr, &other)
    );
    ASSERT_CKR_OK(p11()->C_EncryptInit(other, &pad_, key_));
    EXPECT_CKR_OK(p11()->C_CloseSession(other));
    CK_ULONG need = 0;
    EXPECT_CKR(
        CKR_SESSION_HANDLE_INVALID,
        p11()->C_Encrypt(other, plain_.data(), 16, nullptr, &need)
    );
    // The fixture session and its login are unaffected by the other close.
    std::vector<CK_BYTE> ct;
    EXPECT_CKR_OK(crypt_oneshot(s_, true, &pad_, key_, plain_, ct));
}
