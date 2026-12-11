// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/// @file session_tests.cpp
///
/// Opening, inspecting and closing sessions: every session is serial, a
/// closed or unknown handle is CKR_SESSION_HANDLE_INVALID, C_GetSessionInfo
/// reports the flags a session was opened with and a state that follows the
/// token-wide login, an unknown session or user type changes no login state,
/// and C_CloseAllSessions ends every session of its slot and nothing for an
/// unknown slot. Every case runs in a read-only and a read/write session where
/// the kind matters. What C_Login does with the PIN is in login_tests.cpp.

#include <functional>
#include <gtest/gtest.h>
#include <string>

#include "utils/module.hpp"

namespace
{

/// A kind of session and the states the login moves it between.
struct SessionKind
{
    const char *name;
    CK_FLAGS flags;
    CK_STATE logged_out;
    CK_STATE logged_in;
};

const SessionKind g_kinds[] = {
    { "read-only", CKF_SERIAL_SESSION, CKS_RO_PUBLIC_SESSION, CKS_RO_USER_FUNCTIONS },
    { "read/write",
      CKF_SERIAL_SESSION | CKF_RW_SESSION,
      CKS_RW_PUBLIC_SESSION,
      CKS_RW_USER_FUNCTIONS },
};

/// The state of `s`, or CK_UNAVAILABLE_INFORMATION (no state has that value)
/// when C_GetSessionInfo refuses the handle.
CK_STATE state_of(CK_SESSION_HANDLE s)
{
    CK_SESSION_INFO info{};
    return (p11()->C_GetSessionInfo(s, &info) == CKR_OK) ? info.state : CK_UNAVAILABLE_INFORMATION;
}

/// What C_GetSessionInfo answers for `s`.
CK_RV info_rv(CK_SESSION_HANDLE s)
{
    CK_SESSION_INFO info{};
    return p11()->C_GetSessionInfo(s, &info);
}

} // namespace

/// The fixture's read/write session, with no login at the start. TearDown
/// closes every session of the slot, which also ends the login, so a case that
/// stops between its C_Login and C_Logout, or before it closes the sessions it
/// opened, leaves nothing behind.
class sessions : public PublicSession
{
  protected:
    void SetUp() override
    {
        PublicSession::SetUp();
        if (HasFatalFailure())
        {
            return;
        }
        (void)p11()->C_Logout(s_); /* the login is token-wide: start without one */
    }
    void TearDown() override
    {
        (void)p11()->C_CloseAllSessions(kSlot);
        s_ = 0; /* closed with the others */
        PublicSession::TearDown();
    }
};

TEST_F(sessions, open_needs_the_serial_flag_and_a_handle_pointer)
{
    CK_SESSION_HANDLE h = CK_INVALID_HANDLE;
    EXPECT_CKR(
        CKR_SESSION_PARALLEL_NOT_SUPPORTED,
        p11()->C_OpenSession(kSlot, 0, nullptr, nullptr, &h)
    ) << "CKF_SERIAL_SESSION is mandatory";
    EXPECT_EQ(CK_INVALID_HANDLE, h) << "a refused open hands out no session";
    EXPECT_CKR(
        CKR_ARGUMENTS_BAD,
        p11()->C_OpenSession(kSlot, CKF_SERIAL_SESSION, nullptr, nullptr, nullptr)
    ) << "nowhere to write the handle";
}

TEST_F(sessions, closed_or_unknown_handle_is_session_handle_invalid)
{
    CK_SESSION_HANDLE closed = 0;
    ASSERT_CKR_OK(p11()->C_OpenSession(kSlot, CKF_SERIAL_SESSION, nullptr, nullptr, &closed));
    ASSERT_CKR_OK(p11()->C_CloseSession(closed));
    for (CK_SESSION_HANDLE h : { closed, kInvalidSession })
    {
        SCOPED_TRACE(::testing::Message() << "handle " << h);
        EXPECT_CKR(CKR_SESSION_HANDLE_INVALID, info_rv(h)) << "no such session";
        EXPECT_CKR(CKR_SESSION_HANDLE_INVALID, p11()->C_CloseSession(h)) << "nothing to close";
    }
    EXPECT_CKR_OK(info_rv(s_)) << "the fixture's session stays open";
}

TEST_F(sessions, null_info_pointer_and_parallel_execution_are_refused)
{
    const struct
    {
        const char *call;
        CK_RV want;
        std::function<CK_RV(CK_SESSION_HANDLE)> run;
    } rows[] = {
        { "C_GetSessionInfo without an info pointer",
          CKR_ARGUMENTS_BAD,
          [](CK_SESSION_HANDLE s) { return p11()->C_GetSessionInfo(s, nullptr); } },
        { "C_GetFunctionStatus, a legacy parallel function",
          CKR_FUNCTION_NOT_PARALLEL,
          [](CK_SESSION_HANDLE s) { return p11()->C_GetFunctionStatus(s); } },
        { "C_CancelFunction, a legacy parallel function",
          CKR_FUNCTION_NOT_PARALLEL,
          [](CK_SESSION_HANDLE s) { return p11()->C_CancelFunction(s); } },
    };
    for (const SessionKind &kind : g_kinds)
    {
        SCOPED_TRACE(kind.name);
        CK_SESSION_HANDLE s = 0;
        ASSERT_CKR_OK(p11()->C_OpenSession(kSlot, kind.flags, nullptr, nullptr, &s));
        for (const auto &row : rows)
        {
            EXPECT_CKR(row.want, row.run(s)) << row.call;
        }
        EXPECT_CKR_OK(p11()->C_CloseSession(s)) << "the session survived the refused calls";
    }
    EXPECT_CKR(CKR_ARGUMENTS_BAD, p11()->C_GetSessionInfo(kInvalidSession, nullptr))
        << "the info pointer is checked before the session";
}

TEST_F(sessions, info_follows_login_and_logout)
{
    for (const SessionKind &kind : g_kinds)
    {
        SCOPED_TRACE(kind.name);
        CK_SESSION_HANDLE s = 0;
        ASSERT_CKR_OK(p11()->C_OpenSession(kSlot, kind.flags, nullptr, nullptr, &s));
        CK_SESSION_INFO info{};
        ASSERT_CKR_OK(p11()->C_GetSessionInfo(s, &info));
        EXPECT_EQ(kSlot, info.slotID) << "the slot it was opened on";
        EXPECT_EQ(kind.flags, info.flags) << "exactly the flags the session was opened with";
        EXPECT_EQ(kind.logged_out, info.state) << "public until a login";
        ASSERT_CKR_OK(login_user(s));
        EXPECT_EQ(kind.logged_in, state_of(s)) << "after C_Login on this session";
        ASSERT_CKR_OK(p11()->C_Logout(s));
        EXPECT_EQ(kind.logged_out, state_of(s)) << "after C_Logout";
        EXPECT_CKR_OK(p11()->C_CloseSession(s)) << "the session ends";
    }
}

TEST_F(sessions, unknown_session_or_user_type_changes_no_login_state)
{
    std::string pin = Pkcs11Module::pin();
    auto *p = reinterpret_cast<CK_UTF8CHAR_PTR>(pin.data());
    auto n = static_cast<CK_ULONG>(pin.size());
    constexpr CK_USER_TYPE kUndefinedUser = 99;
    for (const SessionKind &kind : g_kinds)
    {
        SCOPED_TRACE(kind.name);
        CK_SESSION_HANDLE s = 0;
        ASSERT_CKR_OK(p11()->C_OpenSession(kSlot, kind.flags, nullptr, nullptr, &s));
        EXPECT_CKR(CKR_SESSION_HANDLE_INVALID, p11()->C_Login(kInvalidSession, CKU_USER, p, n))
            << "the session is looked up before the PIN";
        EXPECT_CKR(CKR_USER_TYPE_INVALID, p11()->C_Login(s, kUndefinedUser, p, n))
            << "no such user type";
        EXPECT_EQ(kind.logged_out, state_of(s)) << "neither call logged in";

        ASSERT_CKR_OK(login_user(s));
        EXPECT_CKR(CKR_SESSION_HANDLE_INVALID, p11()->C_Logout(kInvalidSession))
            << "the session is looked up before the login state";
        EXPECT_EQ(kind.logged_in, state_of(s)) << "the token stays logged in";
        EXPECT_CKR_OK(p11()->C_Logout(s)) << "the real session logs out";
        EXPECT_CKR_OK(p11()->C_CloseSession(s)) << "the session ends";
    }
}

TEST_F(sessions, login_is_token_wide_and_close_all_ends_every_session_of_the_slot)
{
    CK_SESSION_HANDLE ro1 = 0, ro2 = 0, rw3 = 0;
    ASSERT_CKR_OK(p11()->C_OpenSession(kSlot, CKF_SERIAL_SESSION, nullptr, nullptr, &ro1));
    ASSERT_CKR_OK(p11()->C_OpenSession(kSlot, CKF_SERIAL_SESSION, nullptr, nullptr, &ro2));
    ASSERT_CKR_OK(
        p11()->C_OpenSession(kSlot, CKF_SERIAL_SESSION | CKF_RW_SESSION, nullptr, nullptr, &rw3)
    );
    auto expect_states = [&](CK_STATE ro, CK_STATE rw, const char *when) {
        EXPECT_EQ(ro, state_of(ro1)) << when;
        EXPECT_EQ(ro, state_of(ro2)) << when;
        EXPECT_EQ(rw, state_of(rw3)) << when;
    };
    expect_states(CKS_RO_PUBLIC_SESSION, CKS_RW_PUBLIC_SESSION, "before any login");
    ASSERT_CKR_OK(login_user(ro1));
    expect_states(CKS_RO_USER_FUNCTIONS, CKS_RW_USER_FUNCTIONS, "after C_Login on one session");
    ASSERT_CKR_OK(p11()->C_Logout(rw3));
    expect_states(CKS_RO_PUBLIC_SESSION, CKS_RW_PUBLIC_SESSION, "after C_Logout on another");

    ASSERT_CKR_OK(p11()->C_CloseSession(ro2));
    EXPECT_CKR(CKR_SESSION_HANDLE_INVALID, info_rv(ro2)) << "the closed session";
    EXPECT_CKR_OK(info_rv(ro1)) << "C_CloseSession closes only its session";
    EXPECT_CKR_OK(info_rv(rw3)) << "C_CloseSession closes only its session";

    EXPECT_CKR(CKR_SLOT_ID_INVALID, p11()->C_CloseAllSessions(kInvalidSlot))
        << "a slot beyond the device count";
    EXPECT_CKR_OK(info_rv(ro1)) << "an unknown slot closes nothing";
    EXPECT_CKR_OK(info_rv(rw3)) << "an unknown slot closes nothing";

    ASSERT_CKR_OK(p11()->C_CloseAllSessions(kSlot));
    for (CK_SESSION_HANDLE h : { s_, ro1, ro2, rw3 })
    {
        SCOPED_TRACE(::testing::Message() << "handle " << h);
        EXPECT_CKR(CKR_SESSION_HANDLE_INVALID, info_rv(h)) << "every session of the slot ended";
        EXPECT_CKR(CKR_SESSION_HANDLE_INVALID, p11()->C_CloseSession(h)) << "nothing to close";
    }
    EXPECT_CKR_OK(p11()->C_CloseAllSessions(kSlot)) << "a slot without sessions";
}
