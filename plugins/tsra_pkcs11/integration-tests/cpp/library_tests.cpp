// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/// @file library_tests.cpp
///
/// The calls outside a session: before C_Initialize every entry point answers
/// CKR_CRYPTOKI_NOT_INITIALIZED, C_Initialize takes arguments without mutex
/// callbacks but no reserved pointer, and a second C_Initialize or a
/// C_Finalize with a reserved pointer leaves the module running. The module
/// locks with its own mutex: it takes application mutex callbacks only with
/// CKF_OS_LOCKING_OK and never calls them, refuses them without it with
/// CKR_CANT_LOCK before anything is initialised, and starts no thread of its
/// own. Once it runs,
/// a NULL output pointer is CKR_ARGUMENTS_BAD and an unknown slot
/// CKR_SLOT_ID_INVALID, the slot and mechanism lists follow the two-call rule,
/// the info structures hold blank-padded text and only defined flags, and no
/// slot event ever occurs. Cases of the uninitialized fixture finalize the
/// module first and leave it initialized again.

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <functional>
#include <gtest/gtest.h>
#include <string>
#include <vector>

#include "utils/aes_helpers.hpp"
#include "utils/module.hpp"

namespace
{

/// What the module reports about itself, written here so that a change shows.
const std::string kManufacturer = "Microsoft Corporation";
const std::string kLibraryDescription = "TSRA PKCS#11";
const std::string kTokenModel = "TSRA";
const std::string kSlotDescription = "Azure Integrated HSM partition";

/// Calls of the application mutex callbacks below; the module makes none.
std::atomic<int> g_mutex_calls{ 0 };

CK_RV count_create(CK_VOID_PTR_PTR mutex)
{
    g_mutex_calls++;
    *mutex = nullptr;
    return CKR_OK;
}

CK_RV count_use(CK_VOID_PTR mutex)
{
    (void)mutex;
    g_mutex_calls++;
    return CKR_OK;
}

/// C_Initialize arguments with all four mutex callbacks and `flags`.
CK_C_INITIALIZE_ARGS counting_mutexes(CK_FLAGS flags)
{
    CK_C_INITIALIZE_ARGS args = {};
    args.CreateMutex = count_create;
    args.DestroyMutex = count_use;
    args.LockMutex = count_use;
    args.UnlockMutex = count_use;
    args.flags = flags;
    return args;
}

/// Open a read/write session on the test slot and log the token in.
CK_RV open_and_login(CK_SESSION_HANDLE *s)
{
    CK_RV rv =
        p11()->C_OpenSession(kSlot, CKF_SERIAL_SESSION | CKF_RW_SESSION, nullptr, nullptr, s);
    return (rv == CKR_OK) ? login_user(*s) : rv;
}

/// A call through the module and the code it must answer.
struct Row
{
    const char *call;
    CK_RV want;
    std::function<CK_RV()> run;
};

template <size_t N> std::string text_of(const CK_UTF8CHAR (&field)[N])
{
    return std::string(reinterpret_cast<const char *>(field), N);
}

/// Expect a fixed-width field of an info structure to hold `text` padded with
/// blanks to its full width, the spec's form: no NUL terminator.
template <size_t N>
void expect_padded_text(const CK_UTF8CHAR (&field)[N], const std::string &text, const char *what)
{
    std::string want = text.substr(0, N);
    want.resize(N, ' ');
    EXPECT_EQ(want, text_of(field)) << what << " is its text padded with blanks";
}

/// Expect a fixed-width field whose text the device supplies to be printable
/// throughout, which rules out a NUL terminator or NUL padding.
template <size_t N> void expect_printable_text(const CK_UTF8CHAR (&field)[N], const char *what)
{
    const std::string text = text_of(field);
    EXPECT_TRUE(
        std::all_of(text.begin(), text.end(), [](unsigned char c) { return std::isprint(c) != 0; })
    ) << what
      << " '" << text << "' is printable throughout";
}

} // namespace

// ---------------------------------------------------------------------------
// Before C_Initialize
// ---------------------------------------------------------------------------

class uninitialized : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        ASSERT_NE(p11(), nullptr) << "module not loaded";
        ASSERT_CKR_OK(p11()->C_Finalize(nullptr));
    }
    void TearDown() override
    {
        (void)p11()->C_Finalize(nullptr); /* a case may leave it initialized */
        EXPECT_CKR_OK(p11()->C_Initialize(nullptr));
    }
};

/// A row calling `fn` of the v3.0 function list, which holds every entry point.
#define NOT_INITIALIZED_ROW(fn, ...)                                                               \
    Row                                                                                            \
    {                                                                                              \
        #fn, CKR_CRYPTOKI_NOT_INITIALIZED, [&] { return p11_3()->fn(__VA_ARGS__); }                \
    }

TEST_F(uninitialized, every_entry_point_is_cryptoki_not_initialized)
{
    CK_INFO info{};
    CK_SLOT_INFO slot_info{};
    CK_TOKEN_INFO token_info{};
    CK_MECHANISM_INFO mech_info{};
    CK_SESSION_INFO session_info{};
    CK_ULONG n = 0;
    CK_SLOT_ID slot = 0;
    CK_SESSION_HANDLE session = 0;
    CK_OBJECT_HANDLE object = 0;
    CK_BYTE data[kAesBlock] = {};
    CK_UTF8CHAR pin[] = "1234";
    const CK_ULONG pin_len = sizeof(pin) - 1;
    CK_UTF8CHAR label[sizeof(CK_TOKEN_INFO::label)];
    std::memset(label, ' ', sizeof(label));
    CK_BYTE iv[kAesBlock] = {};
    CK_MECHANISM mech = { CKM_AES_CBC, iv, sizeof(iv) };
    CK_OBJECT_CLASS cls = CKO_DATA;
    CK_ATTRIBUTE tmpl = { CKA_CLASS, &cls, sizeof(cls) };
    const CK_SESSION_HANDLE s = kInvalidSession;
    const CK_OBJECT_HANDLE o = kInvalidObject;
    /* Left out: C_Initialize starts the module, and C_GetFunctionList,
     * C_GetInterfaceList and C_GetInterface work before it by the spec. */
    const Row rows[] = {
        NOT_INITIALIZED_ROW(C_Finalize, nullptr),
        NOT_INITIALIZED_ROW(C_GetInfo, &info),
        NOT_INITIALIZED_ROW(C_GetSlotList, CK_FALSE, nullptr, &n),
        NOT_INITIALIZED_ROW(C_GetSlotInfo, kSlot, &slot_info),
        NOT_INITIALIZED_ROW(C_GetTokenInfo, kSlot, &token_info),
        NOT_INITIALIZED_ROW(C_GetMechanismList, kSlot, nullptr, &n),
        NOT_INITIALIZED_ROW(C_GetMechanismInfo, kSlot, CKM_RSA_PKCS_KEY_PAIR_GEN, &mech_info),
        NOT_INITIALIZED_ROW(C_InitToken, kInvalidSlot, pin, pin_len, label),
        NOT_INITIALIZED_ROW(C_InitPIN, s, pin, pin_len),
        NOT_INITIALIZED_ROW(C_SetPIN, s, pin, pin_len, pin, pin_len),
        NOT_INITIALIZED_ROW(C_OpenSession, kSlot, CKF_SERIAL_SESSION, nullptr, nullptr, &session),
        NOT_INITIALIZED_ROW(C_CloseSession, s),
        NOT_INITIALIZED_ROW(C_CloseAllSessions, kSlot),
        NOT_INITIALIZED_ROW(C_GetSessionInfo, s, &session_info),
        NOT_INITIALIZED_ROW(C_GetOperationState, s, nullptr, &n),
        NOT_INITIALIZED_ROW(C_SetOperationState, s, data, sizeof(data), o, o),
        NOT_INITIALIZED_ROW(C_Login, s, CKU_USER, pin, pin_len),
        NOT_INITIALIZED_ROW(C_Logout, s),
        NOT_INITIALIZED_ROW(C_CreateObject, s, &tmpl, 1, &object),
        NOT_INITIALIZED_ROW(C_CopyObject, s, o, &tmpl, 1, &object),
        NOT_INITIALIZED_ROW(C_DestroyObject, s, o),
        NOT_INITIALIZED_ROW(C_GetObjectSize, s, o, &n),
        NOT_INITIALIZED_ROW(C_GetAttributeValue, s, o, &tmpl, 1),
        NOT_INITIALIZED_ROW(C_SetAttributeValue, s, o, &tmpl, 1),
        NOT_INITIALIZED_ROW(C_FindObjectsInit, s, &tmpl, 1),
        NOT_INITIALIZED_ROW(C_FindObjects, s, &object, 1, &n),
        NOT_INITIALIZED_ROW(C_FindObjectsFinal, s),
        NOT_INITIALIZED_ROW(C_EncryptInit, s, &mech, o),
        NOT_INITIALIZED_ROW(C_Encrypt, s, data, sizeof(data), data, &n),
        NOT_INITIALIZED_ROW(C_EncryptUpdate, s, data, sizeof(data), data, &n),
        NOT_INITIALIZED_ROW(C_EncryptFinal, s, data, &n),
        NOT_INITIALIZED_ROW(C_DecryptInit, s, &mech, o),
        NOT_INITIALIZED_ROW(C_Decrypt, s, data, sizeof(data), data, &n),
        NOT_INITIALIZED_ROW(C_DecryptUpdate, s, data, sizeof(data), data, &n),
        NOT_INITIALIZED_ROW(C_DecryptFinal, s, data, &n),
        NOT_INITIALIZED_ROW(C_DigestInit, s, &mech),
        NOT_INITIALIZED_ROW(C_Digest, s, data, sizeof(data), data, &n),
        NOT_INITIALIZED_ROW(C_DigestUpdate, s, data, sizeof(data)),
        NOT_INITIALIZED_ROW(C_DigestKey, s, o),
        NOT_INITIALIZED_ROW(C_DigestFinal, s, data, &n),
        NOT_INITIALIZED_ROW(C_SignInit, s, &mech, o),
        NOT_INITIALIZED_ROW(C_Sign, s, data, sizeof(data), data, &n),
        NOT_INITIALIZED_ROW(C_SignUpdate, s, data, sizeof(data)),
        NOT_INITIALIZED_ROW(C_SignFinal, s, data, &n),
        NOT_INITIALIZED_ROW(C_SignRecoverInit, s, &mech, o),
        NOT_INITIALIZED_ROW(C_SignRecover, s, data, sizeof(data), data, &n),
        NOT_INITIALIZED_ROW(C_VerifyInit, s, &mech, o),
        NOT_INITIALIZED_ROW(C_Verify, s, data, sizeof(data), data, sizeof(data)),
        NOT_INITIALIZED_ROW(C_VerifyUpdate, s, data, sizeof(data)),
        NOT_INITIALIZED_ROW(C_VerifyFinal, s, data, sizeof(data)),
        NOT_INITIALIZED_ROW(C_VerifyRecoverInit, s, &mech, o),
        NOT_INITIALIZED_ROW(C_VerifyRecover, s, data, sizeof(data), data, &n),
        NOT_INITIALIZED_ROW(C_DigestEncryptUpdate, s, data, sizeof(data), data, &n),
        NOT_INITIALIZED_ROW(C_DecryptDigestUpdate, s, data, sizeof(data), data, &n),
        NOT_INITIALIZED_ROW(C_SignEncryptUpdate, s, data, sizeof(data), data, &n),
        NOT_INITIALIZED_ROW(C_DecryptVerifyUpdate, s, data, sizeof(data), data, &n),
        NOT_INITIALIZED_ROW(C_GenerateKey, s, &mech, &tmpl, 1, &object),
        NOT_INITIALIZED_ROW(C_GenerateKeyPair, s, &mech, &tmpl, 1, &tmpl, 1, &object, &object),
        NOT_INITIALIZED_ROW(C_WrapKey, s, &mech, o, o, data, &n),
        NOT_INITIALIZED_ROW(C_UnwrapKey, s, &mech, o, data, sizeof(data), &tmpl, 1, &object),
        NOT_INITIALIZED_ROW(C_DeriveKey, s, &mech, o, &tmpl, 1, &object),
        NOT_INITIALIZED_ROW(C_SeedRandom, s, data, sizeof(data)),
        NOT_INITIALIZED_ROW(C_GenerateRandom, s, data, sizeof(data)),
        NOT_INITIALIZED_ROW(C_GetFunctionStatus, s),
        NOT_INITIALIZED_ROW(C_CancelFunction, s),
        NOT_INITIALIZED_ROW(C_WaitForSlotEvent, CKF_DONT_BLOCK, &slot, nullptr),
        NOT_INITIALIZED_ROW(C_LoginUser, s, CKU_USER, pin, pin_len, nullptr, 0),
        NOT_INITIALIZED_ROW(C_SessionCancel, s, 0),
        NOT_INITIALIZED_ROW(C_MessageEncryptInit, s, &mech, o),
        NOT_INITIALIZED_ROW(C_EncryptMessage, s, nullptr, 0, data, 0, data, 0, data, &n),
        NOT_INITIALIZED_ROW(C_EncryptMessageBegin, s, nullptr, 0, data, 0),
        NOT_INITIALIZED_ROW(C_EncryptMessageNext, s, nullptr, 0, data, 0, data, &n, 0),
        NOT_INITIALIZED_ROW(C_MessageEncryptFinal, s),
        NOT_INITIALIZED_ROW(C_MessageDecryptInit, s, &mech, o),
        NOT_INITIALIZED_ROW(C_DecryptMessage, s, nullptr, 0, data, 0, data, 0, data, &n),
        NOT_INITIALIZED_ROW(C_DecryptMessageBegin, s, nullptr, 0, data, 0),
        NOT_INITIALIZED_ROW(C_DecryptMessageNext, s, nullptr, 0, data, 0, data, &n, 0),
        NOT_INITIALIZED_ROW(C_MessageDecryptFinal, s),
        NOT_INITIALIZED_ROW(C_MessageSignInit, s, &mech, o),
        NOT_INITIALIZED_ROW(C_SignMessage, s, nullptr, 0, data, 0, data, &n),
        NOT_INITIALIZED_ROW(C_SignMessageBegin, s, nullptr, 0),
        NOT_INITIALIZED_ROW(C_SignMessageNext, s, nullptr, 0, data, 0, data, &n),
        NOT_INITIALIZED_ROW(C_MessageSignFinal, s),
        NOT_INITIALIZED_ROW(C_MessageVerifyInit, s, &mech, o),
        NOT_INITIALIZED_ROW(C_VerifyMessage, s, nullptr, 0, data, 0, data, 0),
        NOT_INITIALIZED_ROW(C_VerifyMessageBegin, s, nullptr, 0),
        NOT_INITIALIZED_ROW(C_VerifyMessageNext, s, nullptr, 0, data, 0, data, 0),
        NOT_INITIALIZED_ROW(C_MessageVerifyFinal, s),
    };
    for (const Row &row : rows)
    {
        EXPECT_CKR(row.want, row.run())
            << row.call << " checks the module state before anything else";
    }
}

#undef NOT_INITIALIZED_ROW

TEST_F(uninitialized, initialize_takes_arguments_without_callbacks_but_no_reserved_pointer)
{
    CK_BYTE reserved = 0;
    const struct
    {
        CK_FLAGS flags;
        CK_VOID_PTR reserved;
        CK_RV want;
        const char *what;
    } rows[] = {
        { 0, nullptr, CKR_OK, "zeroed arguments: no callbacks, the library locks on its own" },
        { CKF_OS_LOCKING_OK, nullptr, CKR_OK, "OS locking without callbacks" },
        { 0, &reserved, CKR_ARGUMENTS_BAD, "pReserved must be NULL" },
    };
    for (const auto &row : rows)
    {
        CK_C_INITIALIZE_ARGS args{}; /* no mutex callbacks */
        args.flags = row.flags;
        args.pReserved = row.reserved;
        EXPECT_CKR(row.want, p11()->C_Initialize(&args)) << row.what;
        const CK_RV running = (row.want == CKR_OK) ? CKR_OK : CKR_CRYPTOKI_NOT_INITIALIZED;
        CK_INFO info{};
        EXPECT_CKR(running, p11()->C_GetInfo(&info))
            << row.what << ": the module runs only if accepted";
        EXPECT_CKR(running, p11()->C_Finalize(nullptr)) << row.what;
    }
}

TEST_F(uninitialized, application_mutexes_without_os_locking_are_cant_lock)
{
    g_mutex_calls = 0;
    CK_C_INITIALIZE_ARGS with_flag = counting_mutexes(CKF_OS_LOCKING_OK);
    ASSERT_CKR_OK(p11()->C_Initialize(&with_flag)) << "the same callbacks with CKF_OS_LOCKING_OK";
    ASSERT_CKR_OK(p11()->C_Finalize(nullptr));

    CK_C_INITIALIZE_ARGS without_flag = counting_mutexes(0);
    EXPECT_CKR(CKR_CANT_LOCK, p11()->C_Initialize(&without_flag))
        << "a module that cannot use the application's mutexes refuses them";
    CK_INFO info = {};
    EXPECT_CKR(CKR_CRYPTOKI_NOT_INITIALIZED, p11()->C_GetInfo(&info))
        << "the refused C_Initialize initialised nothing";
    EXPECT_CKR_OK(p11()->C_Initialize(nullptr)) << "and left nothing that blocks the next one";
    EXPECT_EQ(0, g_mutex_calls.load()) << "the module never calls the application's mutexes";
}

TEST_F(uninitialized, application_mutexes_with_os_locking_ok_initialize)
{
    g_mutex_calls = 0;
    CK_C_INITIALIZE_ARGS args = counting_mutexes(CKF_OS_LOCKING_OK);
    ASSERT_CKR_OK(p11()->C_Initialize(&args))
        << "with CKF_OS_LOCKING_OK the module may lock with the operating system's primitives";
    CK_SESSION_HANDLE s = 0;
    EXPECT_CKR_OK(open_and_login(&s)) << "the module works as after C_Initialize(NULL)";
    EXPECT_EQ(0, g_mutex_calls.load()) << "the module locks with its own mutex, never these";
}

TEST_F(uninitialized, no_new_threads_is_accepted)
{
    CK_C_INITIALIZE_ARGS args = {};
    args.flags = CKF_LIBRARY_CANT_CREATE_OS_THREADS;
    EXPECT_CKR_OK(p11()->C_Initialize(&args)) << "neither the module nor the SDK starts a thread";
    CK_SESSION_HANDLE s = 0;
    EXPECT_CKR_OK(open_and_login(&s));
}

// ---------------------------------------------------------------------------
// Initialized
// ---------------------------------------------------------------------------

TEST(library, a_second_initialize_or_a_reserved_finalize_pointer_keeps_the_module_running)
{
    CK_BYTE reserved = 0;
    const Row rows[] = {
        { "C_Initialize",
          CKR_CRYPTOKI_ALREADY_INITIALIZED,
          [] { return p11()->C_Initialize(nullptr); } },
        { "C_Finalize with pReserved",
          CKR_ARGUMENTS_BAD,
          [&] { return p11()->C_Finalize(&reserved); } },
    };
    for (const Row &row : rows)
    {
        EXPECT_CKR(row.want, row.run()) << row.call;
        CK_INFO info{};
        EXPECT_CKR_OK(p11()->C_GetInfo(&info)) << row.call << " left the module running";
    }
}

TEST(library, null_output_pointers_are_arguments_bad)
{
    const Row rows[] = {
        { "C_GetFunctionList",
          CKR_ARGUMENTS_BAD,
          [] { return p11()->C_GetFunctionList(nullptr); } },
        { "C_GetInfo", CKR_ARGUMENTS_BAD, [] { return p11()->C_GetInfo(nullptr); } },
        { "C_GetSlotList",
          CKR_ARGUMENTS_BAD,
          [] { return p11()->C_GetSlotList(CK_FALSE, nullptr, nullptr); } },
        { "C_GetSlotInfo", CKR_ARGUMENTS_BAD, [] { return p11()->C_GetSlotInfo(kSlot, nullptr); } },
        { "C_GetTokenInfo",
          CKR_ARGUMENTS_BAD,
          [] { return p11()->C_GetTokenInfo(kSlot, nullptr); } },
        { "C_GetMechanismList",
          CKR_ARGUMENTS_BAD,
          [] { return p11()->C_GetMechanismList(kSlot, nullptr, nullptr); } },
        { "C_GetMechanismInfo",
          CKR_ARGUMENTS_BAD,
          [] { return p11()->C_GetMechanismInfo(kSlot, CKM_RSA_PKCS_KEY_PAIR_GEN, nullptr); } },
    };
    for (const Row &row : rows)
    {
        EXPECT_CKR(row.want, row.run()) << row.call << " has nowhere to write its answer";
    }
}

TEST(library, unknown_slot_is_slot_id_invalid)
{
    CK_SLOT_INFO slot_info{};
    CK_TOKEN_INFO token_info{};
    CK_MECHANISM_INFO mech_info{};
    CK_ULONG n = 0;
    const Row rows[] = {
        { "C_GetSlotInfo",
          CKR_SLOT_ID_INVALID,
          [&] { return p11()->C_GetSlotInfo(kInvalidSlot, &slot_info); } },
        { "C_GetTokenInfo",
          CKR_SLOT_ID_INVALID,
          [&] { return p11()->C_GetTokenInfo(kInvalidSlot, &token_info); } },
        { "C_GetMechanismList",
          CKR_SLOT_ID_INVALID,
          [&] { return p11()->C_GetMechanismList(kInvalidSlot, nullptr, &n); } },
        { "C_GetMechanismInfo",
          CKR_SLOT_ID_INVALID,
          [&] {
              return p11()->C_GetMechanismInfo(kInvalidSlot, CKM_RSA_PKCS_KEY_PAIR_GEN, &mech_info);
          } },
    };
    for (const Row &row : rows)
    {
        EXPECT_CKR(row.want, row.run()) << row.call << " on a slot beyond the device count";
    }
}

TEST(library, lists_report_their_length_to_a_short_or_long_buffer)
{
    constexpr CK_ULONG kUnwritten = 0xA5A5A5A5;
    constexpr CK_ULONG kExtra = 3; /* entries a long buffer has beyond the list */
    const struct
    {
        const char *call;
        std::function<CK_RV(CK_ULONG *, CK_ULONG *)> list;
    } rows[] = {
        { "C_GetSlotList",
          [](CK_ULONG *out, CK_ULONG *n) { return p11()->C_GetSlotList(CK_FALSE, out, n); } },
        { "C_GetMechanismList",
          [](CK_ULONG *out, CK_ULONG *n) { return p11()->C_GetMechanismList(kSlot, out, n); } },
    };
    for (const auto &row : rows)
    {
        SCOPED_TRACE(row.call);
        CK_ULONG count = 0;
        ASSERT_CKR_OK(row.list(nullptr, &count));
        ASSERT_GT(count, 0u);
        std::vector<CK_ULONG> out(count + kExtra, kUnwritten);
        CK_ULONG n = count - 1;
        EXPECT_CKR(CKR_BUFFER_TOO_SMALL, row.list(out.data(), &n)) << "one entry short";
        EXPECT_EQ(count, n) << "a short buffer learns the length the list needs";
        n = count + kExtra;
        EXPECT_CKR_OK(row.list(out.data(), &n)) << "a longer buffer is fine";
        EXPECT_EQ(count, n) << "a long buffer learns the length the list filled";
        EXPECT_EQ(kUnwritten, out[count]) << "nothing is written past the list";
    }
}

TEST(library, info_holds_blank_padded_text_and_only_defined_flags)
{
    const CK_FLAGS defined_slot_flags = CKF_TOKEN_PRESENT | CKF_REMOVABLE_DEVICE | CKF_HW_SLOT;
    const CK_FLAGS defined_token_flags =
        CKF_RNG | CKF_WRITE_PROTECTED | CKF_LOGIN_REQUIRED | CKF_USER_PIN_INITIALIZED |
        CKF_RESTORE_KEY_NOT_NEEDED | CKF_CLOCK_ON_TOKEN | CKF_PROTECTED_AUTHENTICATION_PATH |
        CKF_DUAL_CRYPTO_OPERATIONS | CKF_TOKEN_INITIALIZED | CKF_SECONDARY_AUTHENTICATION |
        CKF_USER_PIN_COUNT_LOW | CKF_USER_PIN_FINAL_TRY | CKF_USER_PIN_LOCKED |
        CKF_USER_PIN_TO_BE_CHANGED | CKF_SO_PIN_COUNT_LOW | CKF_SO_PIN_FINAL_TRY |
        CKF_SO_PIN_LOCKED | CKF_SO_PIN_TO_BE_CHANGED | CKF_ERROR_STATE;

    CK_INFO info{};
    ASSERT_CKR_OK(p11()->C_GetInfo(&info));
    expect_padded_text(info.manufacturerID, kManufacturer, "the library manufacturerID");
    expect_padded_text(info.libraryDescription, kLibraryDescription, "the libraryDescription");

    auto slot_list = [](CK_BBOOL token_present) {
        CK_ULONG n = 0;
        EXPECT_CKR_OK(p11()->C_GetSlotList(token_present, nullptr, &n));
        std::vector<CK_SLOT_ID> slots(n);
        EXPECT_CKR_OK(p11()->C_GetSlotList(token_present, slots.data(), &n));
        slots.resize(n);
        return slots;
    };
    const std::vector<CK_SLOT_ID> all = slot_list(CK_FALSE);
    const std::vector<CK_SLOT_ID> with_token = slot_list(CK_TRUE);
    ASSERT_FALSE(all.empty());
    ASSERT_FALSE(with_token.empty());

    for (CK_SLOT_ID slot : all)
    {
        SCOPED_TRACE(::testing::Message() << "slot " << slot);
        CK_SLOT_INFO si{};
        ASSERT_CKR_OK(p11()->C_GetSlotInfo(slot, &si));
        /* The description names the device path, which the device supplies. */
        expect_printable_text(si.slotDescription, "the slotDescription");
        EXPECT_TRUE(text_of(si.slotDescription).starts_with(kSlotDescription + " ["))
            << "the slotDescription names the partition";
        expect_padded_text(si.manufacturerID, kManufacturer, "the slot manufacturerID");
        EXPECT_EQ(0u, si.flags & ~defined_slot_flags) << "only defined slot flags are set";
    }
    for (CK_SLOT_ID slot : with_token)
    {
        SCOPED_TRACE(::testing::Message() << "slot " << slot);
        EXPECT_NE(all.end(), std::find(all.begin(), all.end(), slot))
            << "a slot with a token is in the list of all slots";
        CK_TOKEN_INFO ti{};
        ASSERT_CKR_OK(p11()->C_GetTokenInfo(slot, &ti));
        expect_printable_text(ti.label, "the token label");
        expect_padded_text(ti.manufacturerID, kManufacturer, "the token manufacturerID");
        expect_padded_text(ti.model, kTokenModel, "the token model");
        expect_printable_text(ti.serialNumber, "the token serialNumber");
        EXPECT_EQ(0u, ti.flags & ~defined_token_flags) << "only defined token flags are set";
    }
}

TEST(library, slot_events_never_occur_and_the_wait_checks_its_arguments)
{
    constexpr CK_FLAGS kUndefinedFlag = 0x2; /* C_WaitForSlotEvent defines only CKF_DONT_BLOCK */
    CK_SLOT_ID slot = kInvalidSlot;
    CK_BYTE reserved = 0;
    auto non_blocking = [&] { return p11()->C_WaitForSlotEvent(CKF_DONT_BLOCK, &slot, nullptr); };
    const Row rows[] = {
        { "a first non-blocking call: the partitions are not hot-pluggable",
          CKR_NO_EVENT,
          non_blocking },
        { "a second non-blocking call", CKR_NO_EVENT, non_blocking },
        { "a blocking call would never return",
          CKR_FUNCTION_NOT_SUPPORTED,
          [&] { return p11()->C_WaitForSlotEvent(0, &slot, nullptr); } },
        { "pReserved must be NULL",
          CKR_ARGUMENTS_BAD,
          [&] { return p11()->C_WaitForSlotEvent(CKF_DONT_BLOCK, &slot, &reserved); } },
        { "no slot pointer to write an event to",
          CKR_ARGUMENTS_BAD,
          [] { return p11()->C_WaitForSlotEvent(CKF_DONT_BLOCK, nullptr, nullptr); } },
        { "a flag other than CKF_DONT_BLOCK",
          CKR_ARGUMENTS_BAD,
          [&] {
              return p11()->C_WaitForSlotEvent(CKF_DONT_BLOCK | kUndefinedFlag, &slot, nullptr);
          } },
    };
    for (const Row &row : rows)
    {
        EXPECT_CKR(row.want, row.run()) << row.call;
    }
}
