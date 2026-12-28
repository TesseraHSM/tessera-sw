// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/// @file thread_tests.cpp
///
/// The module under concurrent callers. Threads with a session each use one
/// token key and one session key at once and get what one thread gets alone,
/// and slot queries run while other threads open and close sessions. Threads
/// that call C_Initialize at once on the running module, with flags 0 and with
/// CKF_OS_LOCKING_OK, each get CKR_CRYPTOKI_ALREADY_INITIALIZED and then the
/// slot list and token info one thread gets alone. The concurrent cases show
/// liveness and results, not the absence of data races, which only a ThreadSanitizer build could
/// show.

#include <gtest/gtest.h>
#include <string>
#include <vector>

#include "utils/aes_helpers.hpp"
#include "utils/deadline.hpp"
#include "utils/ec_helpers.hpp"
#include "utils/host_crypto.hpp"
#include "utils/module.hpp"

namespace
{

/// Threads of the concurrent cases (the first case's name says eight) and
/// rounds per thread: fixed, so every run makes the same calls.
constexpr size_t kThreads = 8;
constexpr size_t kRounds = 100;
/// Threads that open and close sessions while one thread queries the slot.
constexpr size_t kOpeners = 4;

} // namespace

/// A logged-in session; the token key a case makes is destroyed after it.
class threads : public UserSession
{
  protected:
    void TearDown() override
    {
        if (token_key_ != CK_INVALID_HANDLE)
        {
            (void)p11()->C_DestroyObject(s_, token_key_); /* leave the token store as found */
        }
        UserSession::TearDown();
    }

    CK_OBJECT_HANDLE token_key_ = CK_INVALID_HANDLE;
};

TEST_F(threads, sessions_on_eight_threads_encrypt_and_sign_in_parallel)
{
    ASSERT_CKR_OK(gen_family_key(s_, CKM_AES_CBC, CK_TRUE, CK_TRUE, "threads", &token_key_));
    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE prv = CK_INVALID_HANDLE;
    ASSERT_CKR_OK(gen_p256(s_, &pub, &prv));
    std::vector<CK_BYTE> point = ec_point(s_, pub);
    ASSERT_FALSE(point.empty());
    host::Pkey host_key = host::ec_public("P-256", point);
    const std::vector<CK_BYTE> msg = pattern(4 * kAesBlock);
    CK_BYTE iv[kAesBlock] = {};
    CK_MECHANISM cbc = { CKM_AES_CBC, iv, sizeof(iv) };
    std::vector<CK_BYTE> reference;
    ASSERT_CKR_OK(crypt_oneshot(s_, true, &cbc, token_key_, msg, reference)) << "one thread alone";
    ASSERT_FALSE(reference.empty());

    struct Round
    {
        CK_RV encrypt_rv = CKR_GENERAL_ERROR;
        std::vector<CK_BYTE> ciphertext;
        CK_RV sign_rv = CKR_GENERAL_ERROR;
        std::vector<CK_BYTE> signature;
    };
    std::vector<CK_RV> opened(kThreads, CKR_GENERAL_ERROR);
    std::vector<CK_RV> closed(kThreads, CKR_GENERAL_ERROR);
    std::vector<std::vector<Round>> rounds(kThreads);
    run_threads(kThreads, [&](size_t t) {
        // A session of its own; the login is token-wide, so it is a user session.
        CK_SESSION_HANDLE s = CK_INVALID_HANDLE;
        opened[t] = p11()->C_OpenSession(kSlot, CKF_SERIAL_SESSION, nullptr, nullptr, &s);
        if (opened[t] != CKR_OK)
        {
            return;
        }
        CK_BYTE own_iv[kAesBlock] = {};
        CK_MECHANISM own_cbc = { CKM_AES_CBC, own_iv, sizeof(own_iv) };
        for (size_t r = 0; r < kRounds; r++)
        {
            Round round;
            round.encrypt_rv = crypt_oneshot(s, true, &own_cbc, token_key_, msg, round.ciphertext);
            round.sign_rv = sign_oneshot(s, CKM_ECDSA_SHA256, prv, msg, round.signature);
            rounds[t].push_back(std::move(round));
        }
        closed[t] = p11()->C_CloseSession(s);
    });

    for (size_t t = 0; t < kThreads; t++)
    {
        SCOPED_TRACE("thread " + std::to_string(t));
        EXPECT_CKR_OK(opened[t]);
        EXPECT_CKR_OK(closed[t]);
        EXPECT_EQ(kRounds, rounds[t].size()) << "the thread ran every round";
        // Each thread reports its first failing round, not all of them.
        bool thread_ok = true;
        for (size_t r = 0; (r < rounds[t].size()) && thread_ok; r++)
        {
            const Round &round = rounds[t][r];
            bool verified = host::ecdsa_verify(host_key.get(), "SHA256", msg, round.signature);
            thread_ok = (round.encrypt_rv == CKR_OK) && (round.ciphertext == reference) &&
                        (round.sign_rv == CKR_OK) && verified;
            EXPECT_CKR_OK(round.encrypt_rv) << "round " << r;
            EXPECT_EQ(reference, round.ciphertext)
                << "round " << r << ": one key, IV and message give one ciphertext on every thread";
            EXPECT_CKR_OK(round.sign_rv) << "round " << r;
            EXPECT_TRUE(verified) << "round " << r << ": the host verifies the signature";
        }
    }
}

TEST_F(threads, slot_queries_run_while_other_threads_open_and_close_sessions)
{
    CK_TOKEN_INFO before = {};
    ASSERT_CKR_OK(p11()->C_GetTokenInfo(kSlot, &before));
    ASSERT_GE(before.ulSessionCount, 1u) << "the fixture's session";

    struct Query
    {
        CK_RV slot_list = CKR_GENERAL_ERROR;
        CK_RV slot_info = CKR_GENERAL_ERROR;
        CK_RV token_info = CKR_GENERAL_ERROR;
        CK_ULONG session_count = 0;
        CK_RV mechanism_info = CKR_GENERAL_ERROR;
    };
    std::vector<Query> queries;
    std::vector<std::vector<CK_RV>> opener_rvs(kOpeners);
    run_threads(1 + kOpeners, [&](size_t t) {
        for (size_t r = 0; r < kRounds; r++)
        {
            if (t == 0)
            {
                Query q;
                CK_ULONG n = 0;
                q.slot_list = p11()->C_GetSlotList(CK_TRUE, nullptr, &n);
                CK_SLOT_INFO slot = {};
                q.slot_info = p11()->C_GetSlotInfo(kSlot, &slot);
                CK_TOKEN_INFO token = {};
                q.token_info = p11()->C_GetTokenInfo(kSlot, &token);
                q.session_count = token.ulSessionCount;
                CK_MECHANISM_INFO mech = {};
                q.mechanism_info = p11()->C_GetMechanismInfo(kSlot, CKM_AES_CBC, &mech);
                queries.push_back(q);
                continue;
            }
            // The fixture's session stays open, so no close here is the slot's
            // last one, which would log the token out.
            CK_SESSION_HANDLE s = CK_INVALID_HANDLE;
            CK_RV rv = p11()->C_OpenSession(
                kSlot,
                CKF_SERIAL_SESSION | CKF_RW_SESSION,
                nullptr,
                nullptr,
                &s
            );
            opener_rvs[t - 1].push_back(rv);
            if (rv == CKR_OK)
            {
                opener_rvs[t - 1].push_back(p11()->C_CloseSession(s));
            }
        }
    });

    EXPECT_EQ(kRounds, queries.size()) << "the query thread ran every round";
    // The query thread reports its first failing round; the openers still report theirs.
    bool queries_ok = true;
    for (size_t r = 0; (r < queries.size()) && queries_ok; r++)
    {
        const Query &q = queries[r];
        queries_ok = (q.slot_list == CKR_OK) && (q.slot_info == CKR_OK) &&
                     (q.token_info == CKR_OK) && (q.mechanism_info == CKR_OK) &&
                     (q.session_count >= before.ulSessionCount) &&
                     (q.session_count <= before.ulSessionCount + kOpeners);
        EXPECT_CKR_OK(q.slot_list) << "round " << r;
        EXPECT_CKR_OK(q.slot_info) << "round " << r;
        EXPECT_CKR_OK(q.token_info) << "round " << r;
        EXPECT_CKR_OK(q.mechanism_info) << "round " << r;
        EXPECT_GE(q.session_count, before.ulSessionCount)
            << "round " << r << ": the fixture's session is always counted";
        EXPECT_LE(q.session_count, before.ulSessionCount + kOpeners)
            << "round " << r << ": at most one more session per opening thread";
    }
    for (size_t t = 0; t < kOpeners; t++)
    {
        SCOPED_TRACE("opener " + std::to_string(t));
        EXPECT_EQ(2 * kRounds, opener_rvs[t].size()) << "every open succeeded and was closed";
        bool opener_ok = true; /* its first failing call only */
        for (size_t i = 0; (i < opener_rvs[t].size()) && opener_ok; i++)
        {
            opener_ok = (opener_rvs[t][i] == CKR_OK);
            EXPECT_CKR_OK(opener_rvs[t][i]) << "call " << i;
        }
    }
}

TEST_F(threads, initialize_on_eight_threads_is_already_initialized_and_queries_agree)
{
    CK_ULONG count = 0;
    ASSERT_CKR_OK(p11()->C_GetSlotList(CK_TRUE, nullptr, &count));
    std::vector<CK_SLOT_ID> slots(count);
    ASSERT_CKR_OK(p11()->C_GetSlotList(CK_TRUE, slots.data(), &count));
    slots.resize(count);
    ASSERT_FALSE(slots.empty());
    CK_TOKEN_INFO alone = {};
    ASSERT_CKR_OK(p11()->C_GetTokenInfo(kSlot, &alone)) << "one thread alone";

    struct Answer
    {
        CK_RV init_flags_0 = CKR_GENERAL_ERROR;
        CK_RV init_os_locking = CKR_GENERAL_ERROR;
        CK_RV slot_list = CKR_GENERAL_ERROR;
        std::vector<CK_SLOT_ID> slots;
        CK_RV token_info = CKR_GENERAL_ERROR;
        CK_TOKEN_INFO token = {};
    };
    std::vector<Answer> answers(kThreads);
    run_threads(kThreads, [&](size_t t) {
        Answer &a = answers[t];
        // Arguments of its own, as each library in one process passes them.
        CK_C_INITIALIZE_ARGS flags_0 = {};
        CK_C_INITIALIZE_ARGS os_locking = {};
        os_locking.flags = CKF_OS_LOCKING_OK;
        a.init_flags_0 = p11()->C_Initialize(&flags_0);
        a.init_os_locking = p11()->C_Initialize(&os_locking);
        CK_ULONG n = 0;
        a.slot_list = p11()->C_GetSlotList(CK_TRUE, nullptr, &n);
        if (a.slot_list == CKR_OK)
        {
            a.slots.resize(n);
            a.slot_list = p11()->C_GetSlotList(CK_TRUE, a.slots.data(), &n);
            a.slots.resize(n);
        }
        a.token_info = p11()->C_GetTokenInfo(kSlot, &a.token);
    });

    auto text = [](const CK_UTF8CHAR *p, size_t n) {
        return std::string(reinterpret_cast<const char *>(p), n);
    };
    for (size_t t = 0; t < kThreads; t++)
    {
        SCOPED_TRACE("thread " + std::to_string(t));
        const Answer &a = answers[t];
        EXPECT_CKR(CKR_CRYPTOKI_ALREADY_INITIALIZED, a.init_flags_0)
            << "a second C_Initialize with flags 0 leaves the running module alone";
        EXPECT_CKR(CKR_CRYPTOKI_ALREADY_INITIALIZED, a.init_os_locking)
            << "a second C_Initialize with CKF_OS_LOCKING_OK leaves the running module alone";
        EXPECT_CKR_OK(a.slot_list);
        EXPECT_EQ(slots, a.slots) << "the slot list one thread gets alone";
        EXPECT_CKR_OK(a.token_info);
        EXPECT_EQ(
            text(alone.label, sizeof(alone.label)),
            text(a.token.label, sizeof(a.token.label))
        ) << "the token one thread gets alone";
        EXPECT_EQ(
            text(alone.serialNumber, sizeof(alone.serialNumber)),
            text(a.token.serialNumber, sizeof(a.token.serialNumber))
        );
        EXPECT_EQ(alone.flags, a.token.flags);
        EXPECT_EQ(alone.ulSessionCount, a.token.ulSessionCount)
            << "no thread opened or closed a session";
    }
}
