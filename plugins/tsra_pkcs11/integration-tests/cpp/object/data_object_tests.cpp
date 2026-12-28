// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/// @file data_object_tests.cpp
///
/// A public data object through C_CreateObject, C_GetAttributeValue and the
/// search calls: an unknown session or object and NULL pointers are refused
/// and hand out nothing, one read fills several attributes and marks an
/// unknown type unavailable while it fills the others, a search matches
/// class, application and the exact label and survives refused calls. The
/// unfiltered search returns the same set in any page size, hides private
/// objects while logged out and lists them while logged in, and every object
/// it returns has a size. The attribute policy matrix is unit-tested in
/// tests/attr_policy_test.c, the store's search in tests/objstore_file_test.c.

#include <algorithm>
#include <cstring>
#include <functional>
#include <gtest/gtest.h>
#include <iterator>
#include <string>
#include <vector>

#include "utils/aes_helpers.hpp"
#include "utils/module.hpp"

namespace
{

CK_OBJECT_CLASS g_data = CKO_DATA;
CK_BBOOL g_false = CK_FALSE;
const char g_app[] = "tsra-data-object";
/// Sent with its terminating NUL, so a match compares the exact bytes.
const CK_ATTRIBUTE g_app_attr = { CKA_APPLICATION, const_cast<char *>(g_app), sizeof(g_app) };
const char g_label[] = "data-object";
CK_BYTE g_value[] = { 0xDE, 0xAD, 0xBE, 0xEF };
/// A buffer larger than any attribute these cases read.
constexpr size_t kBufLen = 64;
/// Room for more handles than a search for the fixture's object can return.
constexpr CK_ULONG kSearchRoom = 4;

/// The sorted handles an unfiltered search of `s` returns, drained `page`
/// handles at a time. A failing search fails the test rather than returning
/// fewer handles.
std::vector<CK_OBJECT_HANDLE> enumerate(CK_SESSION_HANDLE s, CK_ULONG page)
{
    std::vector<CK_OBJECT_HANDLE> found;
    EXPECT_CKR_OK(find_all(s, page, found)) << "a failed search lists only part of the objects";
    std::sort(found.begin(), found.end());
    return found;
}

bool contains(const std::vector<CK_OBJECT_HANDLE> &handles, CK_OBJECT_HANDLE h)
{
    return std::find(handles.begin(), handles.end(), h) != handles.end();
}

} // namespace

// ---------------------------------------------------------------------------
// One public session object
// ---------------------------------------------------------------------------

class data_object : public PublicSession
{
  protected:
    void SetUp() override
    {
        PublicSession::SetUp();
        if (HasFatalFailure())
        {
            return;
        }
        CK_ATTRIBUTE tmpl[] = {
            { CKA_CLASS, &g_data, sizeof(g_data) },     { CKA_TOKEN, &g_false, sizeof(g_false) },
            { CKA_PRIVATE, &g_false, sizeof(g_false) }, g_app_attr,
            { CKA_VALUE, g_value, sizeof(g_value) },    label_attr(g_label),
        };
        ASSERT_CKR_OK(p11()->C_CreateObject(s_, tmpl, std::size(tmpl), &h_));
    }

    /// A search template for data objects of this application with `label`.
    std::vector<CK_ATTRIBUTE> search_for(const char *label) const
    {
        return { { CKA_CLASS, &g_data, sizeof(g_data) }, g_app_attr, label_attr(label) };
    }

    CK_OBJECT_HANDLE h_ = CK_INVALID_HANDLE;
};

TEST_F(data_object, create_refuses_an_unknown_session_null_pointers_and_an_empty_template)
{
    CK_ATTRIBUTE t[] = {
        { CKA_CLASS, &g_data, sizeof(g_data) },
        { CKA_TOKEN, &g_false, sizeof(g_false) },
        g_app_attr,
        { CKA_VALUE, g_value, sizeof(g_value) },
    };
    const CK_ULONG count = std::size(t);
    CK_OBJECT_HANDLE o = CK_INVALID_HANDLE;
    const struct
    {
        const char *what;
        CK_RV want;
        std::function<CK_RV()> run;
    } rows[] = {
        { "the whole template", CKR_OK, [&] { return p11()->C_CreateObject(s_, t, count, &o); } },
        { "an unknown session",
          CKR_SESSION_HANDLE_INVALID,
          [&] { return p11()->C_CreateObject(kInvalidSession, t, count, &o); } },
        { "no handle pointer",
          CKR_ARGUMENTS_BAD,
          [&] { return p11()->C_CreateObject(s_, t, count, nullptr); } },
        { "no template for a count",
          CKR_ARGUMENTS_BAD,
          [&] { return p11()->C_CreateObject(s_, nullptr, count, &o); } },
        { "a template cut to no entries has no class",
          CKR_TEMPLATE_INCOMPLETE,
          [&] { return p11()->C_CreateObject(s_, t, 0, &o); } },
    };
    for (const auto &row : rows)
    {
        o = CK_INVALID_HANDLE;
        EXPECT_CKR(row.want, row.run()) << row.what;
        if (row.want == CKR_OK)
        {
            EXPECT_NE(CK_INVALID_HANDLE, o) << row.what << " creates an object";
        }
        else
        {
            EXPECT_EQ(CK_INVALID_HANDLE, o) << row.what << ": a refused create hands out no object";
        }
    }
}

TEST_F(data_object, get_refuses_an_unknown_session_or_object_a_null_template_and_a_short_buffer)
{
    char buf[kBufLen] = {};
    CK_ATTRIBUTE label = { CKA_LABEL, buf, sizeof(buf) };
    const struct
    {
        const char *what;
        CK_RV want;
        CK_ULONG capacity;
        std::function<CK_RV()> run;
    } rows[] = {
        { "the object's label",
          CKR_OK,
          sizeof(buf),
          [&] { return p11()->C_GetAttributeValue(s_, h_, &label, 1); } },
        { "an unknown session",
          CKR_SESSION_HANDLE_INVALID,
          sizeof(buf),
          [&] { return p11()->C_GetAttributeValue(kInvalidSession, h_, &label, 1); } },
        { "an unknown object",
          CKR_OBJECT_HANDLE_INVALID,
          sizeof(buf),
          [&] { return p11()->C_GetAttributeValue(s_, kInvalidObject, &label, 1); } },
        { "no template for a count",
          CKR_ARGUMENTS_BAD,
          sizeof(buf),
          [&] { return p11()->C_GetAttributeValue(s_, h_, nullptr, 1); } },
        { "a buffer shorter than the label",
          CKR_BUFFER_TOO_SMALL,
          1,
          [&] { return p11()->C_GetAttributeValue(s_, h_, &label, 1); } },
    };
    for (const auto &row : rows)
    {
        label.ulValueLen = row.capacity;
        EXPECT_CKR(row.want, row.run()) << row.what;
    }
}

TEST_F(data_object, one_read_fills_several_attributes)
{
    char label[kBufLen] = {};
    CK_OBJECT_CLASS cls = CK_UNAVAILABLE_INFORMATION;
    CK_BBOOL token = CK_TRUE;
    CK_BYTE value[kBufLen] = {};
    CK_ATTRIBUTE tmpl[] = {
        { CKA_LABEL, label, sizeof(label) },
        { CKA_CLASS, &cls, sizeof(cls) },
        { CKA_TOKEN, &token, sizeof(token) },
        { CKA_VALUE, value, sizeof(value) },
    };
    ASSERT_CKR_OK(p11()->C_GetAttributeValue(s_, h_, tmpl, std::size(tmpl)));
    ASSERT_EQ(sizeof(g_label) - 1, tmpl[0].ulValueLen);
    EXPECT_EQ(0, std::memcmp(label, g_label, tmpl[0].ulValueLen)) << "the label";
    EXPECT_EQ(sizeof(cls), tmpl[1].ulValueLen) << "a CK_OBJECT_CLASS";
    EXPECT_EQ(static_cast<CK_OBJECT_CLASS>(CKO_DATA), cls) << "the class";
    EXPECT_EQ(sizeof(token), tmpl[2].ulValueLen) << "a CK_BBOOL";
    EXPECT_EQ(CK_FALSE, token) << "a session object";
    ASSERT_EQ(sizeof(g_value), tmpl[3].ulValueLen);
    EXPECT_EQ(0, std::memcmp(value, g_value, sizeof(g_value))) << "the value";
}

TEST_F(data_object, unknown_type_is_unavailable_while_the_others_are_filled)
{
    constexpr CK_ATTRIBUTE_TYPE kUndefinedType = 999; /* no PKCS#11 attribute */
    CK_BYTE buf[kBufLen] = {};
    CK_OBJECT_CLASS cls = CK_UNAVAILABLE_INFORMATION;
    CK_ATTRIBUTE tmpl[] = {
        { kUndefinedType, buf, sizeof(buf) },
        { CKA_CLASS, &cls, sizeof(cls) },
    };
    EXPECT_CKR(
        CKR_ATTRIBUTE_TYPE_INVALID,
        p11()->C_GetAttributeValue(s_, h_, tmpl, std::size(tmpl))
    ) << "one entry the object does not have";
    EXPECT_EQ(CK_UNAVAILABLE_INFORMATION, tmpl[0].ulValueLen) << "the unknown type is marked";
    EXPECT_EQ(sizeof(cls), tmpl[1].ulValueLen) << "the read went on past it";
    EXPECT_EQ(static_cast<CK_OBJECT_CLASS>(CKO_DATA), cls) << "and filled the class";
}

TEST_F(data_object, search_matches_class_application_and_the_exact_label)
{
    const std::string prefix(g_label, sizeof(g_label) - 2);
    const std::string suffixed = std::string(g_label) + "-suffix";
    const struct
    {
        const char *label;
        std::vector<CK_OBJECT_HANDLE> want;
        const char *what;
    } rows[] = {
        { g_label, { h_ }, "the object's own label" },
        { suffixed.c_str(), {}, "the label with a suffix" },
        { prefix.c_str(), {}, "a prefix of the label" },
    };
    for (const auto &row : rows)
    {
        SCOPED_TRACE(row.what);
        std::vector<CK_ATTRIBUTE> tmpl = search_for(row.label);
        ASSERT_CKR_OK(p11()->C_FindObjectsInit(s_, tmpl.data(), tmpl.size()));
        CK_OBJECT_HANDLE found[kSearchRoom] = {};
        CK_ULONG n = 0;
        EXPECT_CKR_OK(p11()->C_FindObjects(s_, found, std::size(found), &n)) << "the first page";
        EXPECT_EQ(row.want, std::vector<CK_OBJECT_HANDLE>(found, found + std::min(n, kSearchRoom)))
            << "matches compare the whole value";
        EXPECT_CKR_OK(p11()->C_FindObjects(s_, found, std::size(found), &n)) << "the next page";
        EXPECT_EQ(0u, n) << "the search is drained";
        EXPECT_CKR_OK(p11()->C_FindObjectsFinal(s_)) << "the search ends";
    }
}

TEST_F(data_object, search_survives_calls_with_an_unknown_session_or_null_pointers)
{
    std::vector<CK_ATTRIBUTE> tmpl = search_for(g_label);
    EXPECT_CKR(
        CKR_SESSION_HANDLE_INVALID,
        p11()->C_FindObjectsInit(kInvalidSession, tmpl.data(), tmpl.size())
    ) << "C_FindObjectsInit on an unknown session";
    ASSERT_CKR_OK(p11()->C_FindObjectsInit(s_, tmpl.data(), tmpl.size()));
    CK_OBJECT_HANDLE found[kSearchRoom] = {};
    CK_ULONG n = 0;
    const struct
    {
        const char *what;
        CK_RV want;
        std::function<CK_RV()> run;
    } rows[] = {
        { "C_FindObjects on an unknown session",
          CKR_SESSION_HANDLE_INVALID,
          [&] { return p11()->C_FindObjects(kInvalidSession, found, std::size(found), &n); } },
        { "C_FindObjects without a handle array",
          CKR_ARGUMENTS_BAD,
          [&] { return p11()->C_FindObjects(s_, nullptr, 1, &n); } },
        { "C_FindObjects without a count pointer",
          CKR_ARGUMENTS_BAD,
          [&] { return p11()->C_FindObjects(s_, found, std::size(found), nullptr); } },
        { "C_FindObjectsFinal on an unknown session",
          CKR_SESSION_HANDLE_INVALID,
          [] { return p11()->C_FindObjectsFinal(kInvalidSession); } },
    };
    for (const auto &row : rows)
    {
        EXPECT_CKR(row.want, row.run()) << row.what;
    }
    EXPECT_CKR_OK(p11()->C_FindObjects(s_, found, std::size(found), &n))
        << "the refused calls left the search running";
    ASSERT_EQ(1u, n);
    EXPECT_EQ(h_, found[0]) << "and it still finds the object";
    EXPECT_CKR_OK(p11()->C_FindObjectsFinal(s_)) << "the search ends";
    EXPECT_CKR(CKR_OPERATION_NOT_INITIALIZED, p11()->C_FindObjects(s_, found, std::size(found), &n))
        << "C_FindObjectsFinal ended the search";
}

// ---------------------------------------------------------------------------
// Unfiltered search
// ---------------------------------------------------------------------------

/// Page sizes of a drained search: one handle per call, a page the public
/// objects overflow, and one they fit.
constexpr CK_ULONG kPageOfOne = 1;
constexpr CK_ULONG kPage = 10;
constexpr CK_ULONG kLargePage = 1024;

/// A read-only session next to the fixture's read/write one, and private
/// token objects of the case's own, a key and a data object. TearDown closes
/// the session and destroys the objects even when the case fails, so no
/// token object outlives it in the file store.
class object_enumeration : public PublicSession
{
  protected:
    void SetUp() override
    {
        PublicSession::SetUp();
        if (HasFatalFailure())
        {
            return;
        }
        ASSERT_CKR_OK(p11()->C_OpenSession(kSlot, CKF_SERIAL_SESSION, nullptr, nullptr, &ro_));
    }

    void create_private_objects()
    {
        ASSERT_CKR_OK(login_user(s_));
        ASSERT_CKR_OK(gen_family_key(s_, CKM_AES_CBC, CK_TRUE, CK_TRUE, "enum-private", &key_));
        ASSERT_CKR_OK(create_data(s_, CK_TRUE, CK_TRUE, "enum-private", &data_));
    }

    void TearDown() override
    {
        if (ro_ != 0)
        {
            (void)p11()->C_CloseSession(ro_);
        }
        if ((s_ != 0) && ((key_ != CK_INVALID_HANDLE) || (data_ != CK_INVALID_HANDLE)))
        {
            abandon_operations(s_);
            (void)login_user(s_); /* the objects are private; may be logged in already */
            for (CK_OBJECT_HANDLE h : { key_, data_ })
            {
                if (h != CK_INVALID_HANDLE)
                {
                    EXPECT_CKR_OK(p11()->C_DestroyObject(s_, h));
                }
            }
        }
        if (s_ != 0)
        {
            (void)p11()->C_Logout(s_); /* a case may end logged in */
        }
        PublicSession::TearDown();
    }

    CK_SESSION_HANDLE ro_ = 0;
    CK_OBJECT_HANDLE key_ = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE data_ = CK_INVALID_HANDLE;
};

TEST_F(object_enumeration, public_sessions_list_only_public_objects_alike_in_any_page_size)
{
    ASSERT_NO_FATAL_FAILURE(create_private_objects());
    ASSERT_CKR_OK(p11()->C_Logout(s_));
    std::vector<CK_OBJECT_HANDLE> public_objects(kPage + 1);
    for (CK_OBJECT_HANDLE &h : public_objects)
    {
        ASSERT_CKR_OK(create_data(s_, CK_FALSE, CK_FALSE, "enum-public", &h));
    }

    for (CK_SESSION_HANDLE s : { ro_, s_ })
    {
        SCOPED_TRACE((s == ro_) ? "read-only" : "read/write");
        const std::vector<CK_OBJECT_HANDLE> all = enumerate(s, kPageOfOne);
        EXPECT_EQ(all, enumerate(s, kPage)) << "the page size changes nothing";
        EXPECT_EQ(all, enumerate(s, kLargePage)) << "the page size changes nothing";
        EXPECT_FALSE(contains(all, key_)) << "a private key is hidden while logged out";
        EXPECT_FALSE(contains(all, data_)) << "a private data object is hidden while logged out";
        for (CK_OBJECT_HANDLE h : public_objects)
        {
            EXPECT_TRUE(contains(all, h)) << "public object " << h << " is listed";
            CK_ULONG size = 0;
            EXPECT_CKR_OK(p11()->C_GetObjectSize(s, h, &size)) << "object " << h << " has a size";
            CK_BBOOL priv = CK_TRUE;
            EXPECT_CKR_OK(get_attr(s, h, CKA_PRIVATE, &priv)) << "object " << h;
            EXPECT_EQ(CK_FALSE, priv) << "object " << h << " is listed as public";
        }
    }
}

TEST_F(object_enumeration, user_sessions_list_and_size_private_objects_too)
{
    ASSERT_NO_FATAL_FAILURE(create_private_objects());
    for (CK_SESSION_HANDLE s : { ro_, s_ })
    {
        SCOPED_TRACE((s == ro_) ? "read-only" : "read/write");
        const std::vector<CK_OBJECT_HANDLE> all = enumerate(s, kPageOfOne);
        EXPECT_TRUE(contains(all, key_)) << "a logged-in session lists private keys";
        EXPECT_TRUE(contains(all, data_)) << "a logged-in session lists private data objects";
        for (CK_OBJECT_HANDLE h : { key_, data_ })
        {
            CK_ULONG size = 0;
            EXPECT_CKR_OK(p11()->C_GetObjectSize(s, h, &size)) << "object " << h << " has a size";
        }
    }
}
