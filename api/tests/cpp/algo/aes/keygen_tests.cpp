// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include <array>
#include <cstring>
#include <gtest/gtest.h>
#include <tsra_api.h>
#include <vector>

#include "handle/key_handle.hpp"
#include "handle/part_handle.hpp"
#include "handle/part_list_handle.hpp"
#include "handle/session_handle.hpp"
#include "helpers.hpp"
#include "utils/aes_keygen.hpp"
#include "utils/auto_key.hpp"
#include "utils/key_props.hpp"
#include "utils/rsa_keygen.hpp"
#include "utils/utils.hpp"

// GCM authentication failures surface differently per protocol: TBOR reports
// a rejected tag with the status it also uses for a masked key that fails
// authentication (mapped to MASKED_KEY_AUTHENTICATION_FAILED), while the MBOR
// fast path reports a dedicated tag mismatch (AES_GCM_TAG_MISMATCH).
static tsra_status kGcmAuthFailureStatus()
{
    return api_rev_at_least(1, 1) ? TSRA_STATUS_MASKED_KEY_AUTHENTICATION_FAILED
                                  : TSRA_STATUS_AES_GCM_TAG_MISMATCH;
}

class tsra_aes_keygen : public ::testing::Test
{
  protected:
    PartitionListHandle part_list_ = PartitionListHandle{};

    static constexpr uint32_t kMaxKeyLabelLen = 128;

    static tsra_status generate_labeled_aes_key(
        tsra_handle session,
        uint32_t bits,
        bool is_session,
        const std::vector<uint8_t> &label,
        tsra_handle *key
    )
    {
        key_props fields{};
        fields.key_class = TSRA_KEY_CLASS_SECRET;
        fields.key_kind = TSRA_KEY_KIND_AES;
        fields.key_size_bits = bits;
        fields.session_key = is_session;
        fields.encrypt = true;
        fields.decrypt = true;

        std::vector<tsra_key_prop> props;
        build_key_prop_list(fields, props);
        uint8_t empty_label{};
        props.push_back({ .id = TSRA_KEY_PROP_ID_LABEL,
                          .val = label.empty() ? &empty_label : const_cast<uint8_t *>(label.data()),
                          .len = static_cast<uint32_t>(label.size()) });
        tsra_key_prop_list prop_list{ .props = props.data(),
                                      .count = static_cast<uint32_t>(props.size()) };
        tsra_algo algo{};
        algo.id = TSRA_ALGO_ID_AES_KEY_GEN;
        return tsra_key_gen(session, &algo, &prop_list, key);
    }

    static tsra_status unwrap_labeled_aes_key(
        tsra_handle unwrapping_key,
        tsra_buffer &wrapped_key,
        key_props &fields,
        const std::vector<uint8_t> &label,
        tsra_handle *key
    )
    {
        std::vector<tsra_key_prop> props;
        build_key_prop_list(fields, props);
        uint8_t empty_label{};
        props.push_back({ .id = TSRA_KEY_PROP_ID_LABEL,
                          .val = label.empty() ? &empty_label : const_cast<uint8_t *>(label.data()),
                          .len = static_cast<uint32_t>(label.size()) });
        tsra_key_prop_list prop_list{ .props = props.data(),
                                      .count = static_cast<uint32_t>(props.size()) };
        auto oaep_params = build_oaep_sha256_params();
        auto unwrap_params =
            build_rsa_aes_key_unwrap_params(oaep_params, fields.key_kind, fields.key_size_bits);
        auto algo = build_rsa_aes_key_unwrap_algo(unwrap_params);
        return tsra_key_unwrap(&algo, unwrapping_key, &wrapped_key, &prop_list, key);
    }

    // Helper function to compare AES XTS key properties
    static void compare_aes_xts_key_properties(
        tsra_handle original_key,
        tsra_handle unmasked_key,
        uint32_t expected_bits
    )
    {
        compare_key_properties(original_key, unmasked_key);

        // Validate key kind
        tsra_key_kind original_kind;
        tsra_key_prop prop{};
        prop.id = TSRA_KEY_PROP_ID_KIND;
        prop.len = sizeof(tsra_key_kind);

        prop.val = &original_kind;
        tsra_status err = tsra_key_get_prop(original_key, &prop);
        EXPECT_EQ(err, TSRA_STATUS_SUCCESS);
        EXPECT_EQ(original_kind, TSRA_KEY_KIND_AES_XTS);

        // Validate key bit length
        uint32_t original_bits;
        prop.id = TSRA_KEY_PROP_ID_BIT_LEN;
        prop.len = sizeof(uint32_t);

        prop.val = &original_bits;
        err = tsra_key_get_prop(original_key, &prop);
        EXPECT_EQ(err, TSRA_STATUS_SUCCESS);
        EXPECT_EQ(original_bits, expected_bits);
    }

    // Helper: compute tweak + units as little-endian u128 addition
    std::array<uint8_t, 16> tweak_after_units(const uint8_t tweak[16], size_t units)
    {
        // Add units to tweak interpreted as a little-endian 128-bit integer
        uint64_t lo = 0;
        uint64_t hi = 0;
        std::memcpy(&lo, tweak, 8);
        std::memcpy(&hi, tweak + 8, 8);

        uint64_t new_lo = lo + static_cast<uint64_t>(units);
        uint64_t carry = (new_lo < lo) ? 1 : 0;
        uint64_t new_hi = hi + carry;

        std::array<uint8_t, 16> out;
        std::memcpy(out.data(), &new_lo, 8);
        std::memcpy(out.data() + 8, &new_hi, 8);
        return out;
    }
};

// ================================
// AES Key Tests
// ================================

/// Test AES key generation for key sizes of 128
TEST_F(tsra_aes_keygen, session_aes_128_key_generation)
{
    part_list_.for_each_session([](tsra_handle session) {
        session_aes_key_generation_common(
            session,
            TSRA_ALGO_ID_AES_KEY_GEN,
            TSRA_KEY_KIND_AES,
            128
        );
    });
}

/// Test AES key generation for key sizes of 192
TEST_F(tsra_aes_keygen, session_aes_192_key_generation)
{
    part_list_.for_each_session([](tsra_handle session) {
        session_aes_key_generation_common(
            session,
            TSRA_ALGO_ID_AES_KEY_GEN,
            TSRA_KEY_KIND_AES,
            192
        );
    });
}

/// Test AES key generation for key sizes of 256
TEST_F(tsra_aes_keygen, session_aes_256_key_generation)
{
    part_list_.for_each_session([](tsra_handle session) {
        session_aes_key_generation_common(
            session,
            TSRA_ALGO_ID_AES_KEY_GEN,
            TSRA_KEY_KIND_AES,
            256
        );
    });
}

/// Labels preserve exact bytes for every AES size and both Session/App lifetimes.
TEST_F(tsra_aes_keygen, aes_key_gen_label_roundtrip)
{
    const std::vector<std::vector<uint8_t>> labels = {
        {},
        { 'L' },
        std::vector<uint8_t>(kMaxKeyLabelLen - 1, 'L'),
        std::vector<uint8_t>(kMaxKeyLabelLen, 'L'),
        { 0x00, 0x80, 0xff, 'A', 0x00 }
    };

    for (const auto &label : labels)
    {
        for (uint32_t bits : { 128u, 192u, 256u })
        {
            for (bool is_session : { false, true })
            {
                SCOPED_TRACE(
                    ::testing::Message()
                    << "bits=" << bits << " session=" << is_session << " label_len=" << label.size()
                );
                part_list_.for_each_session([&](tsra_handle session) {
                    auto_key key;
                    ASSERT_EQ(
                        generate_labeled_aes_key(session, bits, is_session, label, key.get_ptr()),
                        TSRA_STATUS_SUCCESS
                    );
                    ASSERT_NE(key.get(), 0u);
                    verify_generated_aes_key_properties(
                        key.get(),
                        TSRA_KEY_KIND_AES,
                        bits,
                        is_session,
                        true
                    );

                    std::array<uint8_t, kMaxKeyLabelLen> actual_label{};
                    tsra_key_prop prop{ .id = TSRA_KEY_PROP_ID_LABEL,
                                        .val = actual_label.data(),
                                        .len = static_cast<uint32_t>(actual_label.size()) };
                    ASSERT_EQ(tsra_key_get_prop(key.get(), &prop), TSRA_STATUS_SUCCESS);
                    ASSERT_EQ(prop.len, label.size());
                    ASSERT_LE(prop.len, actual_label.size());
                    EXPECT_EQ(
                        std::vector<uint8_t>(actual_label.begin(), actual_label.begin() + prop.len),
                        label
                    );
                });
            }
        }
    }
}

/// The maximum label succeeds before the one-byte-over-limit request is rejected.
TEST_F(tsra_aes_keygen, aes_key_gen_label_too_long_fails)
{
    const std::vector<uint8_t> max_label(kMaxKeyLabelLen, 'L');
    const std::vector<uint8_t> oversized_label(kMaxKeyLabelLen + 1, 'L');
    const auto expected_error =
        api_rev_at_least(1, 1) ? TSRA_STATUS_INVALID_KEY_PROPS : TSRA_STATUS_INTERNAL_ERROR;

    for (uint32_t bits : { 128u, 192u, 256u })
    {
        for (bool is_session : { false, true })
        {
            SCOPED_TRACE(::testing::Message() << "bits=" << bits << " session=" << is_session);
            part_list_.for_each_session([&](tsra_handle session) {
                auto_key control_key;
                ASSERT_EQ(
                    generate_labeled_aes_key(
                        session,
                        bits,
                        is_session,
                        max_label,
                        control_key.get_ptr()
                    ),
                    TSRA_STATUS_SUCCESS
                );
                ASSERT_NE(control_key.get(), 0u);

                auto_key key;
                ASSERT_EQ(
                    generate_labeled_aes_key(
                        session,
                        bits,
                        is_session,
                        oversized_label,
                        key.get_ptr()
                    ),
                    expected_error
                );
                ASSERT_EQ(key.get(), 0u);
            });
        }
    }
}

/// Labels and imported attributes round-trip for every AES size and Session/App lifetime.
TEST_F(tsra_aes_keygen, aes_key_unwrap_label_roundtrip)
{
    const std::vector<std::vector<uint8_t>> labels = {
        {},
        { 'L' },
        std::vector<uint8_t>(kMaxKeyLabelLen - 1, 'L'),
        std::vector<uint8_t>(kMaxKeyLabelLen, 'L'),
        { 0x00, 0x80, 0xff, 'A', 0x00 }
    };

    for (const auto &label : labels)
    {
        for (uint32_t bits : { 128u, 192u, 256u })
        {
            for (bool is_session : { false, true })
            {
                SCOPED_TRACE(
                    ::testing::Message()
                    << "bits=" << bits << " session=" << is_session << " label_len=" << label.size()
                );
                part_list_.for_each_session([&](tsra_handle session) {
                    auto_key priv_key;
                    auto_key pub_key;
                    ASSERT_EQ(
                        generate_rsa_unwrapping_keypair(
                            session,
                            priv_key.get_ptr(),
                            pub_key.get_ptr()
                        ),
                        TSRA_STATUS_SUCCESS
                    );
                    auto oaep_params = build_oaep_sha256_params();
                    const std::vector<uint8_t> material(bits / 8, 0x42);
                    auto wrapped = wrap_local_aes_key(pub_key.get(), material, bits, oaep_params);
                    ASSERT_FALSE(wrapped.empty());
                    tsra_buffer wrapped_buf{ wrapped.data(),
                                             static_cast<uint32_t>(wrapped.size()) };

                    key_props fields{};
                    fields.key_class = TSRA_KEY_CLASS_SECRET;
                    fields.key_kind = TSRA_KEY_KIND_AES;
                    fields.key_size_bits = bits;
                    fields.session_key = is_session;
                    fields.encrypt = true;
                    fields.decrypt = true;
                    auto_key key;
                    ASSERT_EQ(
                        unwrap_labeled_aes_key(
                            priv_key.get(),
                            wrapped_buf,
                            fields,
                            label,
                            key.get_ptr()
                        ),
                        TSRA_STATUS_SUCCESS
                    );
                    ASSERT_NE(key.get(), 0u);
                    verify_generated_aes_key_properties(
                        key.get(),
                        TSRA_KEY_KIND_AES,
                        bits,
                        is_session,
                        false
                    );

                    std::array<uint8_t, kMaxKeyLabelLen> actual_label{};
                    tsra_key_prop prop{ .id = TSRA_KEY_PROP_ID_LABEL,
                                        .val = actual_label.data(),
                                        .len = static_cast<uint32_t>(actual_label.size()) };
                    ASSERT_EQ(tsra_key_get_prop(key.get(), &prop), TSRA_STATUS_SUCCESS);
                    ASSERT_EQ(prop.len, label.size());
                    ASSERT_LE(prop.len, actual_label.size());
                    EXPECT_EQ(
                        std::vector<uint8_t>(actual_label.begin(), actual_label.begin() + prop.len),
                        label
                    );
                });
            }
        }
    }
}

/// A valid maximum-length label controls the oversized-label rejection for each lifetime.
TEST_F(tsra_aes_keygen, aes_key_unwrap_label_too_long_fails)
{
    const std::vector<uint8_t> max_label(kMaxKeyLabelLen, 'L');
    const std::vector<uint8_t> oversized_label(kMaxKeyLabelLen + 1, 'L');
    const auto expected_error =
        api_rev_at_least(1, 1) ? TSRA_STATUS_INVALID_KEY_PROPS : TSRA_STATUS_INTERNAL_ERROR;

    for (uint32_t bits : { 128u, 192u, 256u })
    {
        for (bool is_session : { false, true })
        {
            SCOPED_TRACE(::testing::Message() << "bits=" << bits << " session=" << is_session);
            part_list_.for_each_session([&](tsra_handle session) {
                auto_key priv_key;
                auto_key pub_key;
                ASSERT_EQ(
                    generate_rsa_unwrapping_keypair(session, priv_key.get_ptr(), pub_key.get_ptr()),
                    TSRA_STATUS_SUCCESS
                );
                auto oaep_params = build_oaep_sha256_params();
                const std::vector<uint8_t> material(bits / 8, 0x42);
                auto wrapped = wrap_local_aes_key(pub_key.get(), material, bits, oaep_params);
                ASSERT_FALSE(wrapped.empty());
                tsra_buffer wrapped_buf{ wrapped.data(), static_cast<uint32_t>(wrapped.size()) };

                key_props fields{};
                fields.key_class = TSRA_KEY_CLASS_SECRET;
                fields.key_kind = TSRA_KEY_KIND_AES;
                fields.key_size_bits = bits;
                fields.session_key = is_session;
                fields.encrypt = true;
                fields.decrypt = true;
                auto_key control_key;
                ASSERT_EQ(
                    unwrap_labeled_aes_key(
                        priv_key.get(),
                        wrapped_buf,
                        fields,
                        max_label,
                        control_key.get_ptr()
                    ),
                    TSRA_STATUS_SUCCESS
                );
                ASSERT_NE(control_key.get(), 0u);

                auto_key key;
                ASSERT_EQ(
                    unwrap_labeled_aes_key(
                        priv_key.get(),
                        wrapped_buf,
                        fields,
                        oversized_label,
                        key.get_ptr()
                    ),
                    expected_error
                );
                ASSERT_EQ(key.get(), 0u);
            });
        }
    }
}

/// Test AES key unwrapping for key sizes of 128
TEST_F(tsra_aes_keygen, aes_128_key_unwrap)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_unwrap_common(session, TSRA_KEY_KIND_AES, 128);
    });
}

/// Test AES key unwrapping for key sizes of 192
TEST_F(tsra_aes_keygen, aes_192_key_unwrap)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_unwrap_common(session, TSRA_KEY_KIND_AES, 192);
    });
}

/// Test AES key unwrapping for key sizes of 256
TEST_F(tsra_aes_keygen, aes_256_key_unwrap)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_unwrap_common(session, TSRA_KEY_KIND_AES, 256);
    });
}

/// Test AES key unmasking for key sizes of 128
TEST_F(tsra_aes_keygen, aes_128_key_unmask)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_unmask_common(session, TSRA_ALGO_ID_AES_KEY_GEN, TSRA_KEY_KIND_AES, 128);
    });
}

/// Test AES key unmasking for key sizes of 192
TEST_F(tsra_aes_keygen, aes_192_key_unmask)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_unmask_common(session, TSRA_ALGO_ID_AES_KEY_GEN, TSRA_KEY_KIND_AES, 192);
    });
}

/// Test AES key unmasking for key sizes of 256
TEST_F(tsra_aes_keygen, aes_256_key_unmask)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_unmask_common(session, TSRA_ALGO_ID_AES_KEY_GEN, TSRA_KEY_KIND_AES, 256);
    });
}

TEST_F(tsra_aes_keygen, key_delete_rejects_session_handle)
{
    part_list_.for_each_session([](tsra_handle session) {
        ASSERT_EQ(tsra_key_delete(session), TSRA_STATUS_UNSUPPORTED_KEY_KIND);
    });
}

TEST_F(tsra_aes_keygen, key_report_rejects_aes_key)
{
    part_list_.for_each_session([](tsra_handle session) {
        auto key = generate_aes_key(session, 128);

        std::array<uint8_t, 16> report_data{};
        tsra_buffer report_data_buf{ report_data.data(),
                                     static_cast<uint32_t>(report_data.size()) };
        std::array<uint8_t, 128> report{};
        tsra_buffer report_buf{ report.data(), static_cast<uint32_t>(report.size()) };

        ASSERT_EQ(
            tsra_generate_key_report(key.get(), &report_data_buf, &report_buf),
            TSRA_STATUS_UNSUPPORTED_KEY_KIND
        );
    });
}

/// verifies AES key unwrap fails when wrapped blob is corrupted
TEST_F(tsra_aes_keygen, aes_key_unwrap_corrupted_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_unwrap_corrupted_fails_common(session, TSRA_KEY_KIND_AES, 256);
    });
}

/// verifies AES key unmask fails when unmasking with corrupted masked blob
TEST_F(tsra_aes_keygen, aes_unmask_corrupted_blob_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_unmask_corrupted_blob_fails_common(
            session,
            TSRA_ALGO_ID_AES_KEY_GEN,
            TSRA_KEY_KIND_AES,
            256
        );
    });
}

/// verifies AES key unwrap fails when unwrapping with wrong algorithm type
TEST_F(tsra_aes_keygen, aes_unwrap_wrong_algo_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        // Use wrong algo ID: AES_CBC is an encryption algo, not a key-unwrap algo
        aes_unwrap_wrong_algo_fails_common(session, TSRA_KEY_KIND_AES, 256, TSRA_ALGO_ID_AES_CBC);
    });
}

/// verifies AES key unmasking produces a usable key that can encrypt and decrypt,
/// and that the unmasked key is independent of the original key by deleting the
/// original key before using the unmasked key
TEST_F(tsra_aes_keygen, aes_unmasked_key_independent_handle)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_unmasked_key_independent_handle_common(
            session,
            TSRA_ALGO_ID_AES_KEY_GEN,
            TSRA_KEY_KIND_AES,
            256
        );
    });
}

/// verifies AES key unwrap fails when the wrapped blob is truncated
TEST_F(tsra_aes_keygen, aes_unwrap_truncated_blob_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_unwrap_truncated_blob_fails_common(session, TSRA_KEY_KIND_AES, 256);
    });
}

/// verifies AES key generation fails when sign flag is set
TEST_F(tsra_aes_keygen, aes_key_gen_with_sign_flag_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_KEY_GEN,
            TSRA_KEY_KIND_AES,
            256,
            { TSRA_KEY_PROP_ID_ENCRYPT, TSRA_KEY_PROP_ID_DECRYPT, TSRA_KEY_PROP_ID_SIGN }
        );
    });
}

/// verifies AES key generation fails when verify flag is set
TEST_F(tsra_aes_keygen, aes_key_gen_with_verify_flag_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_KEY_GEN,
            TSRA_KEY_KIND_AES,
            256,
            { TSRA_KEY_PROP_ID_ENCRYPT, TSRA_KEY_PROP_ID_DECRYPT, TSRA_KEY_PROP_ID_VERIFY }
        );
    });
}

/// verifies AES key generation fails when wrap flag is set
TEST_F(tsra_aes_keygen, aes_key_gen_with_wrap_flag_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_KEY_GEN,
            TSRA_KEY_KIND_AES,
            256,
            { TSRA_KEY_PROP_ID_ENCRYPT, TSRA_KEY_PROP_ID_DECRYPT, TSRA_KEY_PROP_ID_WRAP }
        );
    });
}

/// verifies AES key generation fails when unwrap flag is set
TEST_F(tsra_aes_keygen, aes_key_gen_with_unwrap_flag_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_KEY_GEN,
            TSRA_KEY_KIND_AES,
            256,
            { TSRA_KEY_PROP_ID_ENCRYPT, TSRA_KEY_PROP_ID_DECRYPT, TSRA_KEY_PROP_ID_UNWRAP }
        );
    });
}

/// verifies AES key generation fails when derive flag is set
TEST_F(tsra_aes_keygen, aes_key_gen_with_derive_flag_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_KEY_GEN,
            TSRA_KEY_KIND_AES,
            256,
            { TSRA_KEY_PROP_ID_ENCRYPT, TSRA_KEY_PROP_ID_DECRYPT, TSRA_KEY_PROP_ID_DERIVE }
        );
    });
}

/// verifies AES key generation rejects read-only properties
TEST_F(tsra_aes_keygen, aes_key_gen_with_readonly_property_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        tsra_algo keygen_algo{};
        keygen_algo.id = TSRA_ALGO_ID_AES_KEY_GEN;
        keygen_algo.params = nullptr;
        keygen_algo.len = 0;

        tsra_key_kind key_kind = TSRA_KEY_KIND_AES;
        tsra_key_class key_class = TSRA_KEY_CLASS_SECRET;
        uint32_t bits = 256;
        bool is_session = true;
        bool is_local = true;

        std::vector<tsra_key_prop> props_vec = {
            { .id = TSRA_KEY_PROP_ID_KIND, .val = &key_kind, .len = sizeof(key_kind) },
            { .id = TSRA_KEY_PROP_ID_CLASS, .val = &key_class, .len = sizeof(key_class) },
            { .id = TSRA_KEY_PROP_ID_BIT_LEN, .val = &bits, .len = sizeof(bits) },
            { .id = TSRA_KEY_PROP_ID_SESSION, .val = &is_session, .len = sizeof(is_session) },
            { .id = TSRA_KEY_PROP_ID_LOCAL, .val = &is_local, .len = sizeof(is_local) }
        };

        tsra_key_prop_list prop_list{ .props = props_vec.data(),
                                      .count = static_cast<uint32_t>(props_vec.size()) };

        auto_key key;
        auto err = tsra_key_gen(session, &keygen_algo, &prop_list, key.get_ptr());
        ASSERT_EQ(err, TSRA_STATUS_INVALID_ARGUMENT);
        ASSERT_EQ(key.get(), 0u);
    });
}

/// verifies AES key generation fails when multiple unsupported capabilities are set
/// in properties
TEST_F(tsra_aes_keygen, aes_key_gen_multiple_invalid_flags_fail)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_KEY_GEN,
            TSRA_KEY_KIND_AES,
            256,
            { TSRA_KEY_PROP_ID_ENCRYPT,
              TSRA_KEY_PROP_ID_DECRYPT,
              TSRA_KEY_PROP_ID_SIGN,
              TSRA_KEY_PROP_ID_WRAP,
              TSRA_KEY_PROP_ID_DERIVE }
        );
    });
}

/// verifies AES key generation rejects keys with only unsupported capabilities
TEST_F(tsra_aes_keygen, aes_key_gen_only_invalid_capabilities)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_KEY_GEN,
            TSRA_KEY_KIND_AES,
            256,
            { TSRA_KEY_PROP_ID_SIGN,
              TSRA_KEY_PROP_ID_VERIFY,
              TSRA_KEY_PROP_ID_WRAP,
              TSRA_KEY_PROP_ID_UNWRAP,
              TSRA_KEY_PROP_ID_DERIVE }
        );
    });
}

/// verifies invalid flags are rejected even if encrypt/decrypt permissions are missing
TEST_F(tsra_aes_keygen, aes_key_gen_invalid_flags_without_crypto_permissions)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_KEY_GEN,
            TSRA_KEY_KIND_AES,
            256,
            { TSRA_KEY_PROP_ID_SIGN, TSRA_KEY_PROP_ID_WRAP }
        );
    });
}

/// verifies AES key generation rejects combinations of unsupported capability flags
TEST_F(tsra_aes_keygen, aes_key_gen_multiple_invalid_capabilities)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_multiple_invalid_capabilities_common(
            session,
            TSRA_ALGO_ID_AES_KEY_GEN,
            TSRA_KEY_KIND_AES,
            256
        );
    });
}

/// verifies AES key generation fails when decrypt permission is missing
TEST_F(tsra_aes_keygen, aes_key_gen_no_decrypt_flag_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_KEY_GEN,
            TSRA_KEY_KIND_AES,
            256,
            { TSRA_KEY_PROP_ID_ENCRYPT }
        );
    });
}

/// verifies AES key generation fails when encrypt permission is missing
TEST_F(tsra_aes_keygen, aes_key_gen_no_encrypt_flag_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_KEY_GEN,
            TSRA_KEY_KIND_AES,
            256,
            { TSRA_KEY_PROP_ID_DECRYPT }
        );
    });
}

/// verifies AES key unwrap fails when properties specify wrong bit length (128) for a 256-bit key
TEST_F(tsra_aes_keygen, aes_unwrap_bits_mismatch_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_unwrap_bits_mismatch_fails_common(session, TSRA_KEY_KIND_AES, 256, 128);
    });
}

/// verifies AES unmask fails when unmasking an AES masked blob with the wrong key kind (AES-GCM)
TEST_F(tsra_aes_keygen, aes_unmask_wrong_kind_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_unmask_wrong_kind_fails_common(
            session,
            TSRA_ALGO_ID_AES_KEY_GEN,
            TSRA_KEY_KIND_AES,
            128,
            TSRA_KEY_KIND_AES_GCM
        );
    });
}

/// verifies AES-CBC encryption and decryption roundtrip using an unwrapped key
TEST_F(tsra_aes_keygen, aes_unwrapped_key_roundtrip)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_unwrapped_key_roundtrip_common(session, TSRA_KEY_KIND_AES, 256);
    });
}

/// verifies AES key generation rejects invalid key sizes and returns appropriate error
TEST_F(tsra_aes_keygen, aes_key_generation_invalid_sizes_rejected)
{
    part_list_.for_each_session([](tsra_handle session) {
        // AES is only supported for 128, 192, and 256 bits.
        for (uint32_t bits : { 0u, 1u, 127u, 129u, 191u, 193u, 255u, 257u, 384u, 512u, 1024u })
        {
            aes_key_gen_invalid_props_fail_common(
                session,
                TSRA_ALGO_ID_AES_KEY_GEN,
                TSRA_KEY_KIND_AES,
                bits,
                { TSRA_KEY_PROP_ID_ENCRYPT, TSRA_KEY_PROP_ID_DECRYPT }
            );
        }
    });
}

/// verifies AES key generation with non-session persistence creates a non-session key
/// and succeeds with correct TSRA_KEY_PROP_ID_SESSION property
TEST_F(tsra_aes_keygen, aes_key_gen_persistent)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_persistent_common(session, TSRA_ALGO_ID_AES_KEY_GEN, TSRA_KEY_KIND_AES, 256);
    });
}

/// verifies AES key generation rejects algorithms that are not key-generation algorithms
TEST_F(tsra_aes_keygen, aes_key_gen_rejects_unsupported_algorithm)
{
    part_list_.for_each_session([](tsra_handle session) {
        tsra_algo algo{};
        algo.id = TSRA_ALGO_ID_SHA256;
        algo.params = nullptr;
        algo.len = 0;

        tsra_key_kind key_kind = TSRA_KEY_KIND_AES;
        tsra_key_class key_class = TSRA_KEY_CLASS_SECRET;
        uint32_t bits = 128;
        bool is_session = true;
        bool can_encrypt = true;
        bool can_decrypt = true;

        std::vector<tsra_key_prop> props{
            { TSRA_KEY_PROP_ID_KIND, &key_kind, sizeof(key_kind) },
            { TSRA_KEY_PROP_ID_CLASS, &key_class, sizeof(key_class) },
            { TSRA_KEY_PROP_ID_BIT_LEN, &bits, sizeof(bits) },
            { TSRA_KEY_PROP_ID_SESSION, &is_session, sizeof(is_session) },
            { TSRA_KEY_PROP_ID_ENCRYPT, &can_encrypt, sizeof(can_encrypt) },
            { TSRA_KEY_PROP_ID_DECRYPT, &can_decrypt, sizeof(can_decrypt) },
        };
        tsra_key_prop_list prop_list{ props.data(), static_cast<uint32_t>(props.size()) };

        auto_key key;
        auto err = tsra_key_gen(session, &algo, &prop_list, key.get_ptr());
        ASSERT_EQ(err, TSRA_STATUS_INVALID_ARGUMENT);
        ASSERT_EQ(key.get(), 0u);
    });
}

/// verifies key derivation rejects algorithms that are not key-derivation algorithms
TEST_F(tsra_aes_keygen, aes_key_derive_rejects_unsupported_algorithm)
{
    part_list_.for_each_session([](tsra_handle session) {
        auto base_key = generate_aes_key(session, 128);

        tsra_algo algo{};
        algo.id = TSRA_ALGO_ID_AES_CBC;
        algo.params = nullptr;
        algo.len = 0;

        tsra_key_kind key_kind = TSRA_KEY_KIND_AES;
        tsra_key_class key_class = TSRA_KEY_CLASS_SECRET;
        uint32_t bits = 128;
        bool is_session = true;
        bool can_encrypt = true;
        bool can_decrypt = true;

        std::vector<tsra_key_prop> props{
            { TSRA_KEY_PROP_ID_KIND, &key_kind, sizeof(key_kind) },
            { TSRA_KEY_PROP_ID_CLASS, &key_class, sizeof(key_class) },
            { TSRA_KEY_PROP_ID_BIT_LEN, &bits, sizeof(bits) },
            { TSRA_KEY_PROP_ID_SESSION, &is_session, sizeof(is_session) },
            { TSRA_KEY_PROP_ID_ENCRYPT, &can_encrypt, sizeof(can_encrypt) },
            { TSRA_KEY_PROP_ID_DECRYPT, &can_decrypt, sizeof(can_decrypt) },
        };
        tsra_key_prop_list prop_list{ props.data(), static_cast<uint32_t>(props.size()) };

        auto_key derived_key;
        auto err =
            tsra_key_derive(session, &algo, base_key.get(), &prop_list, derived_key.get_ptr());
        ASSERT_EQ(err, TSRA_STATUS_UNSUPPORTED_ALGORITHM);
        ASSERT_EQ(derived_key.get(), 0u);
    });
}

// ================================
// AES XTS Tests
// ================================

/// verifies AES-XTS 512-bit key generation succeeds with correct properties and capabilities
TEST_F(tsra_aes_keygen, session_aes_xts_512_key_generation)
{
    part_list_.for_each_session([](tsra_handle session) {
        session_aes_key_generation_common(
            session,
            TSRA_ALGO_ID_AES_XTS_KEY_GEN,
            TSRA_KEY_KIND_AES_XTS,
            512
        );
    });
}

/// verifies AES-XTS key generation rejects invalid key sizes and returns appropriate error
TEST_F(tsra_aes_keygen, aes_xts_key_generation_invalid_sizes_rejected)
{
    part_list_.for_each_session([](tsra_handle session) {
        // AES-XTS is only supported for 64-byte keys (512 bits).
        for (uint32_t bits : { 0u, 1u, 128u, 192u, 256u, 384u, 511u, 513u, 1024u })
        {
            aes_key_gen_invalid_props_fail_common(
                session,
                TSRA_ALGO_ID_AES_XTS_KEY_GEN,
                TSRA_KEY_KIND_AES_XTS,
                bits,
                { TSRA_KEY_PROP_ID_ENCRYPT, TSRA_KEY_PROP_ID_DECRYPT }
            );
        }
    });
}

/// Test AES-XTS key unwrapping
TEST_F(tsra_aes_keygen, aes_xts_key_unwrap)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_unwrap_common(session, TSRA_KEY_KIND_AES_XTS, 512);
    });
}

/// Test AES-XTS key unwrapping, and validate the unwrapped key can be used for encryption
/// and decryption with correct tweak handling. Also validates that the unwrapped key has
/// expected properties and capabilities, and is not local to the session.
TEST_F(tsra_aes_keygen, aes_xts_key_unwrap_tweak_handling_roundtrip)
{
    part_list_.for_each_session([this](tsra_handle session) {
        // Step 1: Generate RSA unwrapping key pair
        auto_key wrapping_priv_key;
        auto_key wrapping_pub_key;
        auto err = generate_rsa_unwrapping_keypair(
            session,
            wrapping_priv_key.get_ptr(),
            wrapping_pub_key.get_ptr()
        );
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        ASSERT_NE(wrapping_priv_key.get(), 0);
        ASSERT_NE(wrapping_pub_key.get(), 0);

        // AES-XTS uses two AES-256 keys (total bits=512).
        constexpr size_t key_bytes = 32;
        std::vector<uint8_t> key1_plain(key_bytes, 0x11);
        std::vector<uint8_t> key2_plain(key_bytes, 0x22);
        auto wrapped_blob = build_xts_wrapped_blob(wrapping_pub_key, key1_plain, key2_plain);
        ASSERT_FALSE(wrapped_blob.empty());

        // Step 2: Unwrap the XTS wrapped blob
        tsra_algo_rsa_pkcs_oaep_params oaep_params = build_oaep_sha256_params();

        tsra_algo_rsa_aes_key_wrap_params unwrap_params =
            build_rsa_aes_key_unwrap_params(oaep_params, TSRA_KEY_KIND_AES_XTS, 256);

        tsra_algo unwrap_algo = build_rsa_aes_key_unwrap_algo(unwrap_params);

        tsra_key_kind key_kind = TSRA_KEY_KIND_AES_XTS;
        tsra_key_class key_class = TSRA_KEY_CLASS_SECRET;
        uint32_t bits = 512;
        bool can_encrypt = true;
        bool can_decrypt = true;

        std::vector<tsra_key_prop> unwrap_props_vec;
        unwrap_props_vec.push_back({ TSRA_KEY_PROP_ID_KIND, &key_kind, sizeof(key_kind) });
        unwrap_props_vec.push_back({ TSRA_KEY_PROP_ID_CLASS, &key_class, sizeof(key_class) });
        unwrap_props_vec.push_back({ TSRA_KEY_PROP_ID_BIT_LEN, &bits, sizeof(bits) });
        unwrap_props_vec.push_back({ TSRA_KEY_PROP_ID_ENCRYPT, &can_encrypt, sizeof(can_encrypt) });
        unwrap_props_vec.push_back({ TSRA_KEY_PROP_ID_DECRYPT, &can_decrypt, sizeof(can_decrypt) });

        tsra_key_prop_list unwrap_prop_list{ unwrap_props_vec.data(),
                                             static_cast<uint32_t>(unwrap_props_vec.size()) };

        tsra_buffer wrapped_blob_buf{ wrapped_blob.data(),
                                      static_cast<uint32_t>(wrapped_blob.size()) };

        auto_key xts_key;
        err = tsra_key_unwrap(
            &unwrap_algo,
            wrapping_priv_key,
            &wrapped_blob_buf,
            &unwrap_prop_list,
            xts_key.get_ptr()
        );
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        ASSERT_NE(xts_key, 0);

        // Step 3: Verify unwrapped key properties
        verify_key_property(xts_key, TSRA_KEY_PROP_ID_CLASS, TSRA_KEY_CLASS_SECRET);
        verify_key_property(xts_key, TSRA_KEY_PROP_ID_KIND, TSRA_KEY_KIND_AES_XTS);
        verify_key_property(xts_key, TSRA_KEY_PROP_ID_BIT_LEN, static_cast<uint32_t>(512));
        verify_key_property(xts_key, TSRA_KEY_PROP_ID_ENCRYPT, true);
        verify_key_property(xts_key, TSRA_KEY_PROP_ID_DECRYPT, true);
        verify_key_property(xts_key, TSRA_KEY_PROP_ID_LOCAL, false);

        // Step 4: Encrypt/decrypt roundtrip with tweak handling
        constexpr size_t dul = 64;
        std::vector<uint8_t> plaintext(128, 0x11);
        ASSERT_EQ(plaintext.size(), dul * 2);

        uint8_t tweak[16] = { 0 };

        // One-shot encrypt of 2 data units.
        tsra_algo_aes_xts_params enc_xts_params{};
        std::memcpy(enc_xts_params.sector_num, tweak, 16);
        enc_xts_params.data_unit_length = static_cast<uint32_t>(dul);

        tsra_algo enc_algo{};
        enc_algo.id = TSRA_ALGO_ID_AES_XTS;
        enc_algo.params = &enc_xts_params;
        enc_algo.len = sizeof(enc_xts_params);

        std::vector<uint8_t> ciphertext_full;
        err = single_shot_crypt(
            CryptOperation::Encrypt,
            xts_key,
            &enc_algo,
            plaintext.data(),
            plaintext.size(),
            ciphertext_full
        );
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        ASSERT_EQ(ciphertext_full.size(), plaintext.size());
        ASSERT_NE(ciphertext_full, plaintext) << "Ciphertext should differ from plaintext";

        // Verify tweak was incremented by 2 data units after encrypt
        std::array<uint8_t, 16> expected_tweak_after_2 = tweak_after_units(tweak, 2);
        ASSERT_EQ(std::memcmp(enc_xts_params.sector_num, expected_tweak_after_2.data(), 16), 0)
            << "Encrypt should increment tweak per data unit";

        // Encrypt per-data-unit with tweak and tweak+1; output should match one-shot.
        const uint8_t *pt0 = plaintext.data();
        const uint8_t *pt1 = plaintext.data() + dul;

        tsra_algo_aes_xts_params xts_params0{};
        std::memcpy(xts_params0.sector_num, tweak, 16);
        xts_params0.data_unit_length = static_cast<uint32_t>(dul);
        tsra_algo algo0{};
        algo0.id = TSRA_ALGO_ID_AES_XTS;
        algo0.params = &xts_params0;
        algo0.len = sizeof(xts_params0);

        std::vector<uint8_t> ct0;
        err = single_shot_crypt(CryptOperation::Encrypt, xts_key, &algo0, pt0, dul, ct0);
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);

        std::array<uint8_t, 16> tweak1 = tweak_after_units(tweak, 1);
        tsra_algo_aes_xts_params xts_params1{};
        std::memcpy(xts_params1.sector_num, tweak1.data(), 16);
        xts_params1.data_unit_length = static_cast<uint32_t>(dul);
        tsra_algo algo1{};
        algo1.id = TSRA_ALGO_ID_AES_XTS;
        algo1.params = &xts_params1;
        algo1.len = sizeof(xts_params1);

        std::vector<uint8_t> ct1;
        err = single_shot_crypt(CryptOperation::Encrypt, xts_key, &algo1, pt1, dul, ct1);
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);

        std::vector<uint8_t> ciphertext_split;
        ciphertext_split.reserve(ciphertext_full.size());
        ciphertext_split.insert(ciphertext_split.end(), ct0.begin(), ct0.end());
        ciphertext_split.insert(ciphertext_split.end(), ct1.begin(), ct1.end());
        ASSERT_EQ(ciphertext_split, ciphertext_full) << "Tweak increment mismatch";

        // One-shot decrypt should restore plaintext and increment tweak similarly.
        tsra_algo_aes_xts_params dec_xts_params{};
        std::memcpy(dec_xts_params.sector_num, tweak, 16);
        dec_xts_params.data_unit_length = static_cast<uint32_t>(dul);

        tsra_algo dec_algo{};
        dec_algo.id = TSRA_ALGO_ID_AES_XTS;
        dec_algo.params = &dec_xts_params;
        dec_algo.len = sizeof(dec_xts_params);

        std::vector<uint8_t> decrypted;
        err = single_shot_crypt(
            CryptOperation::Decrypt,
            xts_key,
            &dec_algo,
            ciphertext_full.data(),
            ciphertext_full.size(),
            decrypted
        );
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        ASSERT_EQ(decrypted, plaintext) << "Roundtrip plaintext mismatch";
        ASSERT_EQ(std::memcmp(dec_xts_params.sector_num, expected_tweak_after_2.data(), 16), 0)
            << "Decrypt should increment tweak per data unit";

        // Clean up
        err = tsra_key_delete(wrapping_priv_key);
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        wrapping_priv_key.release();

        err = tsra_key_delete(wrapping_pub_key);
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        wrapping_pub_key.release();

        err = tsra_key_delete(xts_key);
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        xts_key.release();
    });
}

/// Test AES-XTS key unmasking
TEST_F(tsra_aes_keygen, aes_xts_key_unmask)
{
    part_list_.for_each_session([](tsra_handle session) {
        // Step 1: Generate AES-XTS-512 key
        tsra_algo keygen_algo{};
        keygen_algo.id = TSRA_ALGO_ID_AES_XTS_KEY_GEN;
        keygen_algo.params = nullptr;
        keygen_algo.len = 0;

        tsra_key_kind key_kind = TSRA_KEY_KIND_AES_XTS;
        tsra_key_class key_class = TSRA_KEY_CLASS_SECRET;
        uint32_t bits = 512;
        bool is_session = true;
        bool can_encrypt = true;
        bool can_decrypt = true;

        std::vector<tsra_key_prop> props_vec;
        props_vec.push_back({ TSRA_KEY_PROP_ID_KIND, &key_kind, sizeof(key_kind) });
        props_vec.push_back({ TSRA_KEY_PROP_ID_CLASS, &key_class, sizeof(key_class) });
        props_vec.push_back({ TSRA_KEY_PROP_ID_BIT_LEN, &bits, sizeof(bits) });
        props_vec.push_back({ TSRA_KEY_PROP_ID_SESSION, &is_session, sizeof(is_session) });
        props_vec.push_back({ TSRA_KEY_PROP_ID_ENCRYPT, &can_encrypt, sizeof(can_encrypt) });
        props_vec.push_back({ TSRA_KEY_PROP_ID_DECRYPT, &can_decrypt, sizeof(can_decrypt) });

        tsra_key_prop_list prop_list{ props_vec.data(), static_cast<uint32_t>(props_vec.size()) };

        auto_key original_key;
        tsra_status err = tsra_key_gen(session, &keygen_algo, &prop_list, original_key.get_ptr());
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        ASSERT_NE(original_key, 0);

        // Step 2: Encrypt with the original generated key
        constexpr size_t dul = 64;
        std::vector<uint8_t> plaintext(128, 0x33);
        uint8_t tweak[16] = { 0 };

        tsra_algo_aes_xts_params enc_xts_params{};
        std::memcpy(enc_xts_params.sector_num, tweak, 16);
        enc_xts_params.data_unit_length = static_cast<uint32_t>(dul);

        tsra_algo enc_algo{};
        enc_algo.id = TSRA_ALGO_ID_AES_XTS;
        enc_algo.params = &enc_xts_params;
        enc_algo.len = sizeof(enc_xts_params);

        std::vector<uint8_t> ciphertext;
        err = single_shot_crypt(
            CryptOperation::Encrypt,
            original_key,
            &enc_algo,
            plaintext.data(),
            plaintext.size(),
            ciphertext
        );
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);

        // Step 3: Get masked key via property
        uint8_t *masked_key_ptr = nullptr;
        uint32_t masked_key_len = 0;

        tsra_key_prop masked_prop{};
        masked_prop.id = TSRA_KEY_PROP_ID_MASKED_KEY;
        masked_prop.val = masked_key_ptr;
        masked_prop.len = masked_key_len;

        err = tsra_key_get_prop(original_key, &masked_prop);
        ASSERT_EQ(err, TSRA_STATUS_BUFFER_TOO_SMALL);
        ASSERT_GT(masked_prop.len, 0);

        std::vector<uint8_t> masked_key_data(masked_prop.len);
        masked_prop.val = masked_key_data.data();

        err = tsra_key_get_prop(original_key, &masked_prop);
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);

        // Step 4: Unmask the masked key
        tsra_buffer masked_key_buf{};
        masked_key_buf.ptr = masked_key_data.data();
        masked_key_buf.len = static_cast<uint32_t>(masked_key_data.size());

        auto_key unmasked_key;
        err = tsra_key_unmask(
            session,
            TSRA_KEY_KIND_AES_XTS,
            &masked_key_buf,
            unmasked_key.get_ptr()
        );
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        ASSERT_NE(unmasked_key, 0);

        // Step 5: Compare key properties
        compare_aes_xts_key_properties(original_key, unmasked_key, 512);

        // Step 6: Prove the unmasked key is a different key ID by deleting the
        // original key before using the unmasked key.
        err = tsra_key_delete(original_key);
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        original_key.release();

        // Step 7: Decrypt with the unmasked key
        tsra_algo_aes_xts_params dec_xts_params{};
        std::memcpy(dec_xts_params.sector_num, tweak, 16);
        dec_xts_params.data_unit_length = static_cast<uint32_t>(dul);

        tsra_algo dec_algo{};
        dec_algo.id = TSRA_ALGO_ID_AES_XTS;
        dec_algo.params = &dec_xts_params;
        dec_algo.len = sizeof(dec_xts_params);

        std::vector<uint8_t> decrypted;
        err = single_shot_crypt(
            CryptOperation::Decrypt,
            unmasked_key,
            &dec_algo,
            ciphertext.data(),
            ciphertext.size(),
            decrypted
        );
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        ASSERT_EQ(decrypted, plaintext) << "XTS roundtrip mismatch";

        // Clean up
        err = tsra_key_delete(unmasked_key);
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        unmasked_key.release();
    });
}

/// verifies AES-XTS key unwrap fails when the wrapped blob is corrupted
TEST_F(tsra_aes_keygen, aes_xts_key_unwrap_corrupted_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_unwrap_corrupted_fails_common(session, TSRA_KEY_KIND_AES_XTS, 512);
    });
}

/// verifies AES-XTS key unwrap fails when unwrapping with wrong algorithm type
TEST_F(tsra_aes_keygen, aes_xts_unwrap_wrong_algo_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        // Use wrong algo ID: AES_XTS is an encryption algo, not a key-unwrap algo
        aes_unwrap_wrong_algo_fails_common(
            session,
            TSRA_KEY_KIND_AES_XTS,
            512,
            TSRA_ALGO_ID_AES_XTS
        );
    });
}

/// verifies AES-XTS key unmasking produces a usable key that can encrypt and decrypt,
/// and that the unmasked key is independent of the original key by deleting the
/// original key before using the unmasked key
TEST_F(tsra_aes_keygen, aes_xts_unmasked_key_independent_handle)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_unmasked_key_independent_handle_common(
            session,
            TSRA_ALGO_ID_AES_XTS_KEY_GEN,
            TSRA_KEY_KIND_AES_XTS,
            512
        );
    });
}

/// verifies AES-XTS key generation fails when decrypt permission is missing
TEST_F(tsra_aes_keygen, aes_xts_key_gen_no_decrypt_flag_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_XTS_KEY_GEN,
            TSRA_KEY_KIND_AES_XTS,
            512,
            { TSRA_KEY_PROP_ID_ENCRYPT }
        );
    });
}

/// verifies AES-XTS key unmask fails when unmasking with corrupted masked blob
TEST_F(tsra_aes_keygen, aes_xts_unmask_corrupted_blob_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_unmask_corrupted_blob_fails_common(
            session,
            TSRA_ALGO_ID_AES_XTS_KEY_GEN,
            TSRA_KEY_KIND_AES_XTS,
            512
        );
    });
}

/// verifies AES-XTS key generation fails when encrypt permission is missing
TEST_F(tsra_aes_keygen, aes_xts_key_gen_no_encrypt_flag_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_XTS_KEY_GEN,
            TSRA_KEY_KIND_AES_XTS,
            512,
            { TSRA_KEY_PROP_ID_DECRYPT }
        );
    });
}

/// verifies AES-XTS key unwrap fails when properties specify wrong bit length (256) for a 512-bit
/// key
TEST_F(tsra_aes_keygen, aes_xts_unwrap_bits_mismatch_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_unwrap_bits_mismatch_fails_common(session, TSRA_KEY_KIND_AES_XTS, 512, 256);
    });
}

/// verifies AES-XTS key unmask fails when using the wrong key kind
TEST_F(tsra_aes_keygen, aes_xts_unmask_wrong_kind_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_unmask_wrong_kind_fails_common(
            session,
            TSRA_ALGO_ID_AES_XTS_KEY_GEN,
            TSRA_KEY_KIND_AES_XTS,
            512,
            TSRA_KEY_KIND_AES
        );
    });
}

/// verifies AES-XTS key unwrap fails when the wrapped blob is truncated
TEST_F(tsra_aes_keygen, aes_xts_unwrap_truncated_blob_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_unwrap_truncated_blob_fails_common(session, TSRA_KEY_KIND_AES_XTS, 512);
    });
}

/// verifies AES-XTS key generation rejects combinations of unsupported capability flags
TEST_F(tsra_aes_keygen, aes_xts_key_gen_multiple_invalid_capabilities)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_multiple_invalid_capabilities_common(
            session,
            TSRA_ALGO_ID_AES_XTS_KEY_GEN,
            TSRA_KEY_KIND_AES_XTS,
            512
        );
    });
}

/// verifies AES-XTS encryption and decryption roundtrip using an unwrapped key
TEST_F(tsra_aes_keygen, aes_xts_unwrapped_key_roundtrip)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_unwrapped_key_roundtrip_common(session, TSRA_KEY_KIND_AES_XTS, 512);
    });
}

/// verifies AES-XTS key generation with non-session persistence creates a non-session key
/// and succeeds with correct TSRA_KEY_PROP_ID_SESSION property
TEST_F(tsra_aes_keygen, aes_xts_key_gen_persistent)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_persistent_common(
            session,
            TSRA_ALGO_ID_AES_XTS_KEY_GEN,
            TSRA_KEY_KIND_AES_XTS,
            512
        );
    });
}

// ================================
// AES GCM Tests
// ================================

/// Test AES-GCM key generation, and validate the generated key has expected properties
/// and capabilities.
TEST_F(tsra_aes_keygen, session_aes_gcm_256_key_generation)
{
    part_list_.for_each_session([](tsra_handle session) {
        session_aes_key_generation_common(
            session,
            TSRA_ALGO_ID_AES_GCM_KEY_GEN,
            TSRA_KEY_KIND_AES_GCM,
            256
        );
    });
}

/// Test AES-GCM key unmasking for a 256-bit key
TEST_F(tsra_aes_keygen, aes_gcm_256_key_unmask)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_unmask_common(session, TSRA_ALGO_ID_AES_GCM_KEY_GEN, TSRA_KEY_KIND_AES_GCM, 256);
    });
}

/// verifies AES-GCM key can be unwrapped using RSA-AES wrapping
TEST_F(tsra_aes_keygen, aes_gcm_256_key_unwrap)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_unwrap_common(session, TSRA_KEY_KIND_AES_GCM, 256);
    });
}

// Purpose: Validate the complete lifecycle of an AES-GCM-256 key by:
// 1. Wrapping a locally generated AES-GCM key using RSA-AES key wrap
// 2. Unwrapping it into the HSM
// 3. Using the unwrapped key for authenticated encryption
// 4. Decrypting the ciphertext and verifying it matches the original plaintext
// This ensures the key material is correctly transported and functional for cryptographic
// operations.
TEST_F(tsra_aes_keygen, aes_gcm_unwrapped_key_roundtrip)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_unwrapped_key_roundtrip_common(session, TSRA_KEY_KIND_AES_GCM, 256);
    });
}

/// verifies AES-GCM key generation rejects invalid key sizes and returns appropriate error
TEST_F(tsra_aes_keygen, aes_gcm_key_generation_invalid_sizes_rejected)
{
    part_list_.for_each_session([](tsra_handle session) {
        // AES-GCM is only supported for 256 bits.
        for (uint32_t bits : { 0u, 1u, 128u, 192u, 255u, 257u, 384u, 512u, 1024u })
        {
            aes_key_gen_invalid_props_fail_common(
                session,
                TSRA_ALGO_ID_AES_GCM_KEY_GEN,
                TSRA_KEY_KIND_AES_GCM,
                bits,
                { TSRA_KEY_PROP_ID_ENCRYPT, TSRA_KEY_PROP_ID_DECRYPT }
            );
        }
    });
}

/// verifies AES-GCM key generation fails when encrypt flag is not set
TEST_F(tsra_aes_keygen, aes_gcm_key_gen_no_encrypt_flag_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_GCM_KEY_GEN,
            TSRA_KEY_KIND_AES_GCM,
            256,
            { TSRA_KEY_PROP_ID_DECRYPT }
        );
    });
}

/// verifies AES-GCM key generation fails when decrypt flag is not set
TEST_F(tsra_aes_keygen, aes_gcm_key_gen_no_decrypt_flag_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_GCM_KEY_GEN,
            TSRA_KEY_KIND_AES_GCM,
            256,
            { TSRA_KEY_PROP_ID_ENCRYPT }
        );
    });
}

/// verifies AES-GCM key generation with non-session persistence creates a non-session key
/// and succeeds with correct TSRA_KEY_PROP_ID_SESSION property
TEST_F(tsra_aes_keygen, aes_gcm_key_gen_persistent)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_persistent_common(
            session,
            TSRA_ALGO_ID_AES_GCM_KEY_GEN,
            TSRA_KEY_KIND_AES_GCM,
            256
        );
    });
}

/// verifies AES-GCM key unwrap fails when unwrapping with wrong algorithm type
TEST_F(tsra_aes_keygen, aes_gcm_unwrap_wrong_algo_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        // Use wrong algo ID: AES_GCM is an encryption algo, not a key-unwrap algo
        aes_unwrap_wrong_algo_fails_common(
            session,
            TSRA_KEY_KIND_AES_GCM,
            256,
            TSRA_ALGO_ID_AES_GCM
        );
    });
}

/// verifies AES-GCM key unmasking produces a usable key that can encrypt and decrypt,
/// and that the unmasked key is independent of the original key by deleting the
/// original key before using the unmasked key
TEST_F(tsra_aes_keygen, aes_gcm_unmasked_key_independent_handle)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_unmasked_key_independent_handle_common(
            session,
            TSRA_ALGO_ID_AES_GCM_KEY_GEN,
            TSRA_KEY_KIND_AES_GCM,
            256
        );
    });
}

/// verifies AES-GCM decryption fails when decrypting with a corrupted authentication tag
/// note: AES-GCM-specific test since tag is part of AES-GCM params
TEST_F(tsra_aes_keygen, aes_gcm_wrong_tag_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        // Generate AES-GCM-256 key
        tsra_algo keygen_algo{};
        keygen_algo.id = TSRA_ALGO_ID_AES_GCM_KEY_GEN;
        keygen_algo.params = nullptr;
        keygen_algo.len = 0;

        tsra_key_kind key_kind = TSRA_KEY_KIND_AES_GCM;
        tsra_key_class key_class = TSRA_KEY_CLASS_SECRET;
        uint32_t bits = 256;
        bool is_session = true;
        bool can_encrypt = true;
        bool can_decrypt = true;

        std::vector<tsra_key_prop> props_vec = {
            { .id = TSRA_KEY_PROP_ID_KIND, .val = &key_kind, .len = sizeof(key_kind) },
            { .id = TSRA_KEY_PROP_ID_CLASS, .val = &key_class, .len = sizeof(key_class) },
            { .id = TSRA_KEY_PROP_ID_BIT_LEN, .val = &bits, .len = sizeof(bits) },
            { .id = TSRA_KEY_PROP_ID_SESSION, .val = &is_session, .len = sizeof(is_session) },
            { .id = TSRA_KEY_PROP_ID_ENCRYPT, .val = &can_encrypt, .len = sizeof(can_encrypt) },
            { .id = TSRA_KEY_PROP_ID_DECRYPT, .val = &can_decrypt, .len = sizeof(can_decrypt) }
        };

        tsra_key_prop_list prop_list{ .props = props_vec.data(),
                                      .count = static_cast<uint32_t>(props_vec.size()) };

        auto_key key;
        tsra_status err = tsra_key_gen(session, &keygen_algo, &prop_list, key.get_ptr());
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        ASSERT_NE(key, 0);

        // Encrypt
        uint8_t iv[12] = { 1 };
        tsra_algo_aes_gcm_params gcm_params{};
        std::memcpy(gcm_params.iv, iv, sizeof(iv));
        std::memset(gcm_params.tag, 0, sizeof(gcm_params.tag));
        gcm_params.aad = nullptr;

        tsra_algo crypt_algo{};
        crypt_algo.id = TSRA_ALGO_ID_AES_GCM;
        crypt_algo.params = &gcm_params;
        crypt_algo.len = sizeof(gcm_params);

        std::vector<uint8_t> plaintext = { 'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd' };
        tsra_buffer input{ plaintext.data(), static_cast<uint32_t>(plaintext.size()) };
        tsra_buffer output{ nullptr, 0 };

        err = tsra_crypt_encrypt(&crypt_algo, key, &input, &output);
        ASSERT_EQ(err, TSRA_STATUS_BUFFER_TOO_SMALL);
        ASSERT_GT(output.len, 0);

        std::vector<uint8_t> ciphertext(output.len);
        output.ptr = ciphertext.data();
        err = tsra_crypt_encrypt(&crypt_algo, key, &input, &output);
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        ciphertext.resize(output.len);

        // Save and corrupt the tag
        uint8_t saved_tag[16];
        std::memcpy(saved_tag, gcm_params.tag, sizeof(saved_tag));
        saved_tag[0] ^= 0xFF;

        // Attempt decryption with corrupted tag
        std::memcpy(gcm_params.iv, iv, sizeof(iv));
        std::memcpy(gcm_params.tag, saved_tag, sizeof(saved_tag));

        tsra_buffer cipher_buf{ ciphertext.data(), static_cast<uint32_t>(ciphertext.size()) };
        tsra_buffer plain_buf{ nullptr, 0 };

        // Size query always succeeds
        err = tsra_crypt_decrypt(&crypt_algo, key, &cipher_buf, &plain_buf);
        ASSERT_EQ(err, TSRA_STATUS_BUFFER_TOO_SMALL);
        ASSERT_GT(plain_buf.len, 0);

        // Actual decrypt should fail due to wrong tag
        std::vector<uint8_t> decrypted(plain_buf.len);
        plain_buf.ptr = decrypted.data();
        err = tsra_crypt_decrypt(&crypt_algo, key, &cipher_buf, &plain_buf);
        ASSERT_EQ(err, kGcmAuthFailureStatus());

        // Clean up
        err = tsra_key_delete(key);
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        key.release();
    });
}

/// verifies AES-GCM key unmask fails when using the wrong key kind
TEST_F(tsra_aes_keygen, aes_gcm_unmask_wrong_kind_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_unmask_wrong_kind_fails_common(
            session,
            TSRA_ALGO_ID_AES_GCM_KEY_GEN,
            TSRA_KEY_KIND_AES_GCM,
            256,
            TSRA_KEY_KIND_AES_XTS
        );
    });
}

/// verifies AES-GCM key unwrap fails when properties specify wrong bit length (128) for a 256-bit
/// key
TEST_F(tsra_aes_keygen, aes_gcm_unwrap_bits_mismatch_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_unwrap_bits_mismatch_fails_common(session, TSRA_KEY_KIND_AES_GCM, 256, 128);
    });
}

/// verifies AES-GCM decryption fails when decrypting with a different key than was used to encrypt
/// note: AES-GCM-specific test since AES-CBC & AES-XTS can still decrypt with wrong key
TEST_F(tsra_aes_keygen, aes_gcm_wrong_key_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        // Generate two keys
        tsra_algo keygen_algo{};
        keygen_algo.id = TSRA_ALGO_ID_AES_GCM_KEY_GEN;
        keygen_algo.params = nullptr;
        keygen_algo.len = 0;

        tsra_key_kind key_kind = TSRA_KEY_KIND_AES_GCM;
        tsra_key_class key_class = TSRA_KEY_CLASS_SECRET;
        uint32_t bits = 256;
        bool is_session = true;
        bool can_encrypt = true;
        bool can_decrypt = true;

        std::vector<tsra_key_prop> props_vec = {
            { .id = TSRA_KEY_PROP_ID_KIND, .val = &key_kind, .len = sizeof(key_kind) },
            { .id = TSRA_KEY_PROP_ID_CLASS, .val = &key_class, .len = sizeof(key_class) },
            { .id = TSRA_KEY_PROP_ID_BIT_LEN, .val = &bits, .len = sizeof(bits) },
            { .id = TSRA_KEY_PROP_ID_SESSION, .val = &is_session, .len = sizeof(is_session) },
            { .id = TSRA_KEY_PROP_ID_ENCRYPT, .val = &can_encrypt, .len = sizeof(can_encrypt) },
            { .id = TSRA_KEY_PROP_ID_DECRYPT, .val = &can_decrypt, .len = sizeof(can_decrypt) }
        };

        tsra_key_prop_list prop_list{ .props = props_vec.data(),
                                      .count = static_cast<uint32_t>(props_vec.size()) };

        auto_key key1;
        tsra_status err = tsra_key_gen(session, &keygen_algo, &prop_list, key1.get_ptr());
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        ASSERT_NE(key1, 0);

        auto_key key2;
        err = tsra_key_gen(session, &keygen_algo, &prop_list, key2.get_ptr());
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        ASSERT_NE(key2, 0);

        std::vector<uint8_t> plaintext;
        std::vector<uint8_t> iv;
        tsra_algo_aes_gcm_params gcm_params{};
        tsra_algo enc_algo{};

        iv = std::vector<uint8_t>(12, 1);
        std::memcpy(gcm_params.iv, iv.data(), iv.size());
        std::memset(gcm_params.tag, 0, sizeof(gcm_params.tag));
        gcm_params.aad = nullptr;

        enc_algo.id = TSRA_ALGO_ID_AES_GCM;
        enc_algo.params = &gcm_params;
        enc_algo.len = sizeof(gcm_params);

        plaintext = { 'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd' };

        tsra_buffer input{ plaintext.data(), static_cast<uint32_t>(plaintext.size()) };
        tsra_buffer output{ nullptr, 0 };

        // Encrypt with key1
        err = tsra_crypt_encrypt(&enc_algo, key1, &input, &output);
        ASSERT_EQ(err, TSRA_STATUS_BUFFER_TOO_SMALL);
        ASSERT_GT(output.len, 0);

        std::vector<uint8_t> ciphertext(output.len);
        output.ptr = ciphertext.data();
        err = tsra_crypt_encrypt(&enc_algo, key1, &input, &output);
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        ciphertext.resize(output.len);

        tsra_algo dec_algo{};

        // Save the tag from encryption
        uint8_t saved_tag[16];
        std::memcpy(saved_tag, gcm_params.tag, sizeof(saved_tag));

        // Attempt decryption with key2 (wrong key)
        std::memcpy(gcm_params.iv, iv.data(), iv.size());
        std::memcpy(gcm_params.tag, saved_tag, sizeof(saved_tag));

        dec_algo.id = TSRA_ALGO_ID_AES_GCM;
        dec_algo.params = &gcm_params;
        dec_algo.len = sizeof(gcm_params);

        tsra_buffer cipher_buf{ ciphertext.data(), static_cast<uint32_t>(ciphertext.size()) };
        tsra_buffer plain_buf{ nullptr, 0 };

        // Size query always succeeds
        err = tsra_crypt_decrypt(&dec_algo, key2, &cipher_buf, &plain_buf);
        ASSERT_EQ(err, TSRA_STATUS_BUFFER_TOO_SMALL);
        ASSERT_GT(plain_buf.len, 0);

        // Actual decrypt should fail due to wrong key
        std::vector<uint8_t> decrypted(plain_buf.len);
        plain_buf.ptr = decrypted.data();
        err = tsra_crypt_decrypt(&dec_algo, key2, &cipher_buf, &plain_buf);
        ASSERT_EQ(err, kGcmAuthFailureStatus());

        // Clean up
        err = tsra_key_delete(key1);
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        key1.release();

        err = tsra_key_delete(key2);
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        key2.release();
    });
}

/// verifies AES-GCM key unwrap fails when wrapped blob is corrupted
TEST_F(tsra_aes_keygen, aes_gcm_key_unwrap_corrupted_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_unwrap_corrupted_fails_common(session, TSRA_KEY_KIND_AES_GCM, 256);
    });
}

/// verifies AES-GCM key unmask fails when unmasking with corrupted masked blob
TEST_F(tsra_aes_keygen, aes_gcm_unmask_corrupted_blob_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_unmask_corrupted_blob_fails_common(
            session,
            TSRA_ALGO_ID_AES_GCM_KEY_GEN,
            TSRA_KEY_KIND_AES_GCM,
            256
        );
    });
}

/// verifies AES-GCM key unwrap fails when the wrapped blob is truncated
TEST_F(tsra_aes_keygen, aes_gcm_unwrap_truncated_blob_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_unwrap_truncated_blob_fails_common(session, TSRA_KEY_KIND_AES_GCM, 256);
    });
}

/// verifies AES-GCM key generation rejects combinations of unsupported capability flags
TEST_F(tsra_aes_keygen, aes_gcm_key_gen_multiple_invalid_capabilities)
{
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_multiple_invalid_capabilities_common(
            session,
            TSRA_ALGO_ID_AES_GCM_KEY_GEN,
            TSRA_KEY_KIND_AES_GCM,
            256
        );
    });
}

/// verifies AES key generation rejects null algorithm, property list, and output handle
TEST_F(tsra_aes_keygen, aes_key_gen_rejects_null_arguments)
{
    part_list_.for_each_session([](tsra_handle session) {
        tsra_algo keygen_algo{};
        keygen_algo.id = TSRA_ALGO_ID_AES_KEY_GEN;
        keygen_algo.params = nullptr;
        keygen_algo.len = 0;

        tsra_key_kind key_kind = TSRA_KEY_KIND_AES;
        tsra_key_class key_class = TSRA_KEY_CLASS_SECRET;
        uint32_t bits = 256;
        bool is_session = true;
        bool can_encrypt = true;
        bool can_decrypt = true;

        std::vector<tsra_key_prop> props{
            { TSRA_KEY_PROP_ID_KIND, &key_kind, sizeof(key_kind) },
            { TSRA_KEY_PROP_ID_CLASS, &key_class, sizeof(key_class) },
            { TSRA_KEY_PROP_ID_BIT_LEN, &bits, sizeof(bits) },
            { TSRA_KEY_PROP_ID_SESSION, &is_session, sizeof(is_session) },
            { TSRA_KEY_PROP_ID_ENCRYPT, &can_encrypt, sizeof(can_encrypt) },
            { TSRA_KEY_PROP_ID_DECRYPT, &can_decrypt, sizeof(can_decrypt) },
        };

        tsra_key_prop_list prop_list{ props.data(), static_cast<uint32_t>(props.size()) };

        auto_key key;

        auto err = tsra_key_gen(session, nullptr, &prop_list, key.get_ptr());
        ASSERT_EQ(err, TSRA_STATUS_INVALID_ARGUMENT);
        ASSERT_EQ(key.get(), 0u);

        err = tsra_key_gen(session, &keygen_algo, nullptr, key.get_ptr());
        ASSERT_EQ(err, TSRA_STATUS_INVALID_ARGUMENT);
        ASSERT_EQ(key.get(), 0u);

        err = tsra_key_gen(session, &keygen_algo, &prop_list, nullptr);
        ASSERT_EQ(err, TSRA_STATUS_INVALID_ARGUMENT);
    });
}

/// verifies AES key generation rejects malformed property lengths
TEST_F(tsra_aes_keygen, aes_key_gen_rejects_invalid_property_lengths)
{
    part_list_.for_each_session([](tsra_handle session) {
        tsra_algo keygen_algo{};
        keygen_algo.id = TSRA_ALGO_ID_AES_KEY_GEN;
        keygen_algo.params = nullptr;
        keygen_algo.len = 0;

        tsra_key_kind key_kind = TSRA_KEY_KIND_AES;
        tsra_key_class key_class = TSRA_KEY_CLASS_SECRET;
        uint32_t bits = 256;
        bool is_session = true;
        bool can_encrypt = true;
        bool can_decrypt = true;

        auto expect_keygen_fails = [&](std::vector<tsra_key_prop> &props) {
            tsra_key_prop_list prop_list{ props.data(), static_cast<uint32_t>(props.size()) };

            auto_key key;
            auto err = tsra_key_gen(session, &keygen_algo, &prop_list, key.get_ptr());

            ASSERT_EQ(err, TSRA_STATUS_INVALID_ARGUMENT);
            ASSERT_EQ(key.get(), 0u);
        };

        {
            // BIT_LEN must be sizeof(uint32_t).
            std::vector<tsra_key_prop> props{
                { TSRA_KEY_PROP_ID_KIND, &key_kind, sizeof(key_kind) },
                { TSRA_KEY_PROP_ID_CLASS, &key_class, sizeof(key_class) },
                { TSRA_KEY_PROP_ID_BIT_LEN, &bits, 1 },
                { TSRA_KEY_PROP_ID_SESSION, &is_session, sizeof(is_session) },
                { TSRA_KEY_PROP_ID_ENCRYPT, &can_encrypt, sizeof(can_encrypt) },
                { TSRA_KEY_PROP_ID_DECRYPT, &can_decrypt, sizeof(can_decrypt) },
            };
            expect_keygen_fails(props);
        }

        {
            // Boolean capability properties must use sizeof(bool).
            std::vector<tsra_key_prop> props{
                { TSRA_KEY_PROP_ID_KIND, &key_kind, sizeof(key_kind) },
                { TSRA_KEY_PROP_ID_CLASS, &key_class, sizeof(key_class) },
                { TSRA_KEY_PROP_ID_BIT_LEN, &bits, sizeof(bits) },
                { TSRA_KEY_PROP_ID_SESSION, &is_session, 0 },
                { TSRA_KEY_PROP_ID_ENCRYPT, &can_encrypt, sizeof(can_encrypt) },
                { TSRA_KEY_PROP_ID_DECRYPT, &can_decrypt, sizeof(can_decrypt) },
            };
            expect_keygen_fails(props);
        }

        {
            // KIND must use sizeof(tsra_key_kind).
            std::vector<tsra_key_prop> props{
                { TSRA_KEY_PROP_ID_KIND, &key_kind, 1 },
                { TSRA_KEY_PROP_ID_CLASS, &key_class, sizeof(key_class) },
                { TSRA_KEY_PROP_ID_BIT_LEN, &bits, sizeof(bits) },
                { TSRA_KEY_PROP_ID_SESSION, &is_session, sizeof(is_session) },
                { TSRA_KEY_PROP_ID_ENCRYPT, &can_encrypt, sizeof(can_encrypt) },
                { TSRA_KEY_PROP_ID_DECRYPT, &can_decrypt, sizeof(can_decrypt) },
            };
            expect_keygen_fails(props);
        }
    });
}

/// verifies duplicate BIT_LEN properties do not crash key generation and produce a valid key
TEST_F(tsra_aes_keygen, aes_key_gen_duplicate_bit_len_properties_succeeds)
{
    part_list_.for_each_session([](tsra_handle session) {
        tsra_algo keygen_algo{};
        keygen_algo.id = TSRA_ALGO_ID_AES_KEY_GEN;
        keygen_algo.params = nullptr;
        keygen_algo.len = 0;

        tsra_key_kind key_kind = TSRA_KEY_KIND_AES;
        tsra_key_class key_class = TSRA_KEY_CLASS_SECRET;
        uint32_t bits_128 = 128;
        uint32_t bits_256 = 256;
        bool is_session = true;
        bool can_encrypt = true;
        bool can_decrypt = true;

        std::vector<tsra_key_prop> props{
            { TSRA_KEY_PROP_ID_KIND, &key_kind, sizeof(key_kind) },
            { TSRA_KEY_PROP_ID_CLASS, &key_class, sizeof(key_class) },
            { TSRA_KEY_PROP_ID_BIT_LEN, &bits_128, sizeof(bits_128) },
            { TSRA_KEY_PROP_ID_BIT_LEN, &bits_256, sizeof(bits_256) },
            { TSRA_KEY_PROP_ID_SESSION, &is_session, sizeof(is_session) },
            { TSRA_KEY_PROP_ID_ENCRYPT, &can_encrypt, sizeof(can_encrypt) },
            { TSRA_KEY_PROP_ID_DECRYPT, &can_decrypt, sizeof(can_decrypt) },
        };

        tsra_key_prop_list prop_list{ props.data(), static_cast<uint32_t>(props.size()) };

        auto_key key;
        auto err = tsra_key_gen(session, &keygen_algo, &prop_list, key.get_ptr());

        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        ASSERT_NE(key.get(), 0u);

        verify_key_property(key, TSRA_KEY_PROP_ID_KIND, TSRA_KEY_KIND_AES);
        verify_key_property(key, TSRA_KEY_PROP_ID_CLASS, TSRA_KEY_CLASS_SECRET);
        verify_key_property(key, TSRA_KEY_PROP_ID_ENCRYPT, true);
        verify_key_property(key, TSRA_KEY_PROP_ID_DECRYPT, true);
    });
}

/// verifies AES key generation can apply defaults when SESSION is omitted
TEST_F(tsra_aes_keygen, aes_key_gen_missing_session_property_uses_default)
{
    part_list_.for_each_session([](tsra_handle session) {
        tsra_algo keygen_algo{};
        keygen_algo.id = TSRA_ALGO_ID_AES_KEY_GEN;
        keygen_algo.params = nullptr;
        keygen_algo.len = 0;

        tsra_key_kind key_kind = TSRA_KEY_KIND_AES;
        tsra_key_class key_class = TSRA_KEY_CLASS_SECRET;
        uint32_t bits = 256;
        bool can_encrypt = true;
        bool can_decrypt = true;

        std::vector<tsra_key_prop> props{
            { TSRA_KEY_PROP_ID_KIND, &key_kind, sizeof(key_kind) },
            { TSRA_KEY_PROP_ID_CLASS, &key_class, sizeof(key_class) },
            { TSRA_KEY_PROP_ID_BIT_LEN, &bits, sizeof(bits) },
            { TSRA_KEY_PROP_ID_ENCRYPT, &can_encrypt, sizeof(can_encrypt) },
            { TSRA_KEY_PROP_ID_DECRYPT, &can_decrypt, sizeof(can_decrypt) },
        };

        tsra_key_prop_list prop_list{ props.data(), static_cast<uint32_t>(props.size()) };

        auto_key key;
        auto err = tsra_key_gen(session, &keygen_algo, &prop_list, key.get_ptr());

        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        ASSERT_NE(key.get(), 0u);

        verify_key_property(key, TSRA_KEY_PROP_ID_KIND, TSRA_KEY_KIND_AES);
        verify_key_property(key, TSRA_KEY_PROP_ID_CLASS, TSRA_KEY_CLASS_SECRET);
        verify_key_property(key, TSRA_KEY_PROP_ID_BIT_LEN, static_cast<uint32_t>(256));
        verify_key_property(key, TSRA_KEY_PROP_ID_ENCRYPT, true);
        verify_key_property(key, TSRA_KEY_PROP_ID_DECRYPT, true);
        verify_key_property(key, TSRA_KEY_PROP_ID_SESSION, false);
    });
}

/// verifies key generation result kind follows the requested key properties
TEST_F(tsra_aes_keygen, aes_key_gen_kind_property_controls_generated_key_kind)
{
    if (api_rev_at_least(1, 1))
    {
        return;
    }
    part_list_.for_each_session([](tsra_handle session) {
        tsra_algo keygen_algo{};
        keygen_algo.id = TSRA_ALGO_ID_AES_KEY_GEN;
        keygen_algo.params = nullptr;
        keygen_algo.len = 0;

        tsra_key_kind key_kind = TSRA_KEY_KIND_AES_GCM;
        tsra_key_class key_class = TSRA_KEY_CLASS_SECRET;
        uint32_t bits = 256;
        bool is_session = true;
        bool can_encrypt = true;
        bool can_decrypt = true;

        std::vector<tsra_key_prop> props{
            { TSRA_KEY_PROP_ID_KIND, &key_kind, sizeof(key_kind) },
            { TSRA_KEY_PROP_ID_CLASS, &key_class, sizeof(key_class) },
            { TSRA_KEY_PROP_ID_BIT_LEN, &bits, sizeof(bits) },
            { TSRA_KEY_PROP_ID_SESSION, &is_session, sizeof(is_session) },
            { TSRA_KEY_PROP_ID_ENCRYPT, &can_encrypt, sizeof(can_encrypt) },
            { TSRA_KEY_PROP_ID_DECRYPT, &can_decrypt, sizeof(can_decrypt) },
        };

        tsra_key_prop_list prop_list{ props.data(), static_cast<uint32_t>(props.size()) };

        auto_key key;
        auto err = tsra_key_gen(session, &keygen_algo, &prop_list, key.get_ptr());

        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        ASSERT_NE(key.get(), 0u);

        verify_key_property(key, TSRA_KEY_PROP_ID_KIND, TSRA_KEY_KIND_AES_GCM);
        verify_key_property(key, TSRA_KEY_PROP_ID_BIT_LEN, static_cast<uint32_t>(256));
    });
}

/// verifies AES-XTS key generation fails when sign flag is set
TEST_F(tsra_aes_keygen, aes_xts_key_gen_with_sign_flag_fails)
{
    if (api_rev_at_least(1, 1))
    {
        return;
    }
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_XTS_KEY_GEN,
            TSRA_KEY_KIND_AES_XTS,
            512,
            { TSRA_KEY_PROP_ID_ENCRYPT, TSRA_KEY_PROP_ID_DECRYPT, TSRA_KEY_PROP_ID_SIGN }
        );
    });
}

/// verifies AES-XTS key generation fails when verify flag is set
TEST_F(tsra_aes_keygen, aes_xts_key_gen_with_verify_flag_fails)
{
    if (api_rev_at_least(1, 1))
    {
        return;
    }
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_XTS_KEY_GEN,
            TSRA_KEY_KIND_AES_XTS,
            512,
            { TSRA_KEY_PROP_ID_ENCRYPT, TSRA_KEY_PROP_ID_DECRYPT, TSRA_KEY_PROP_ID_VERIFY }
        );
    });
}

/// verifies AES-XTS key generation fails when wrap flag is set
TEST_F(tsra_aes_keygen, aes_xts_key_gen_with_wrap_flag_fails)
{
    if (api_rev_at_least(1, 1))
    {
        return;
    }
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_XTS_KEY_GEN,
            TSRA_KEY_KIND_AES_XTS,
            512,
            { TSRA_KEY_PROP_ID_ENCRYPT, TSRA_KEY_PROP_ID_DECRYPT, TSRA_KEY_PROP_ID_WRAP }
        );
    });
}

/// verifies AES-XTS key generation fails when unwrap flag is set
TEST_F(tsra_aes_keygen, aes_xts_key_gen_with_unwrap_flag_fails)
{
    if (api_rev_at_least(1, 1))
    {
        return;
    }
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_XTS_KEY_GEN,
            TSRA_KEY_KIND_AES_XTS,
            512,
            { TSRA_KEY_PROP_ID_ENCRYPT, TSRA_KEY_PROP_ID_DECRYPT, TSRA_KEY_PROP_ID_UNWRAP }
        );
    });
}

/// verifies AES-XTS key generation fails when derive flag is set
TEST_F(tsra_aes_keygen, aes_xts_key_gen_with_derive_flag_fails)
{
    if (api_rev_at_least(1, 1))
    {
        return;
    }
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_XTS_KEY_GEN,
            TSRA_KEY_KIND_AES_XTS,
            512,
            { TSRA_KEY_PROP_ID_ENCRYPT, TSRA_KEY_PROP_ID_DECRYPT, TSRA_KEY_PROP_ID_DERIVE }
        );
    });
}

/// verifies AES-GCM key generation fails when sign flag is set
TEST_F(tsra_aes_keygen, aes_gcm_key_gen_with_sign_flag_fails)
{
    if (api_rev_at_least(1, 1))
    {
        return;
    }
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_GCM_KEY_GEN,
            TSRA_KEY_KIND_AES_GCM,
            256,
            { TSRA_KEY_PROP_ID_ENCRYPT, TSRA_KEY_PROP_ID_DECRYPT, TSRA_KEY_PROP_ID_SIGN }
        );
    });
}

/// verifies AES-GCM key generation fails when verify flag is set
TEST_F(tsra_aes_keygen, aes_gcm_key_gen_with_verify_flag_fails)
{
    if (api_rev_at_least(1, 1))
    {
        return;
    }
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_GCM_KEY_GEN,
            TSRA_KEY_KIND_AES_GCM,
            256,
            { TSRA_KEY_PROP_ID_ENCRYPT, TSRA_KEY_PROP_ID_DECRYPT, TSRA_KEY_PROP_ID_VERIFY }
        );
    });
}

/// verifies AES-GCM key generation fails when wrap flag is set
TEST_F(tsra_aes_keygen, aes_gcm_key_gen_with_wrap_flag_fails)
{
    if (api_rev_at_least(1, 1))
    {
        return;
    }
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_GCM_KEY_GEN,
            TSRA_KEY_KIND_AES_GCM,
            256,
            { TSRA_KEY_PROP_ID_ENCRYPT, TSRA_KEY_PROP_ID_DECRYPT, TSRA_KEY_PROP_ID_WRAP }
        );
    });
}

/// verifies AES-GCM key generation fails when unwrap flag is set
TEST_F(tsra_aes_keygen, aes_gcm_key_gen_with_unwrap_flag_fails)
{
    if (api_rev_at_least(1, 1))
    {
        return;
    }
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_GCM_KEY_GEN,
            TSRA_KEY_KIND_AES_GCM,
            256,
            { TSRA_KEY_PROP_ID_ENCRYPT, TSRA_KEY_PROP_ID_DECRYPT, TSRA_KEY_PROP_ID_UNWRAP }
        );
    });
}

/// verifies AES-GCM key generation fails when derive flag is set
TEST_F(tsra_aes_keygen, aes_gcm_key_gen_with_derive_flag_fails)
{
    if (api_rev_at_least(1, 1))
    {
        return;
    }
    part_list_.for_each_session([](tsra_handle session) {
        aes_key_gen_invalid_props_fail_common(
            session,
            TSRA_ALGO_ID_AES_GCM_KEY_GEN,
            TSRA_KEY_KIND_AES_GCM,
            256,
            { TSRA_KEY_PROP_ID_ENCRYPT, TSRA_KEY_PROP_ID_DECRYPT, TSRA_KEY_PROP_ID_DERIVE }
        );
    });
}

/// verifies AES key generation rejects missing required KIND property
TEST_F(tsra_aes_keygen, aes_key_gen_missing_kind_property_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        tsra_algo keygen_algo{};
        keygen_algo.id = TSRA_ALGO_ID_AES_KEY_GEN;
        keygen_algo.params = nullptr;
        keygen_algo.len = 0;

        tsra_key_class key_class = TSRA_KEY_CLASS_SECRET;
        uint32_t bits = 256;
        bool is_session = true;
        bool can_encrypt = true;
        bool can_decrypt = true;

        std::vector<tsra_key_prop> props{
            { TSRA_KEY_PROP_ID_CLASS, &key_class, sizeof(key_class) },
            { TSRA_KEY_PROP_ID_BIT_LEN, &bits, sizeof(bits) },
            { TSRA_KEY_PROP_ID_SESSION, &is_session, sizeof(is_session) },
            { TSRA_KEY_PROP_ID_ENCRYPT, &can_encrypt, sizeof(can_encrypt) },
            { TSRA_KEY_PROP_ID_DECRYPT, &can_decrypt, sizeof(can_decrypt) },
        };

        tsra_key_prop_list prop_list{ props.data(), static_cast<uint32_t>(props.size()) };

        auto_key key;
        auto err = tsra_key_gen(session, &keygen_algo, &prop_list, key.get_ptr());

        ASSERT_EQ(err, TSRA_STATUS_KEY_KIND_NOT_SPECIFIED);
        ASSERT_EQ(key.get(), 0u);
    });
}

/// verifies AES key generation rejects missing required CLASS property
TEST_F(tsra_aes_keygen, aes_key_gen_missing_class_property_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        tsra_algo keygen_algo{};
        keygen_algo.id = TSRA_ALGO_ID_AES_KEY_GEN;
        keygen_algo.params = nullptr;
        keygen_algo.len = 0;

        tsra_key_kind key_kind = TSRA_KEY_KIND_AES;
        uint32_t bits = 256;
        bool is_session = true;
        bool can_encrypt = true;
        bool can_decrypt = true;

        std::vector<tsra_key_prop> props{
            { TSRA_KEY_PROP_ID_KIND, &key_kind, sizeof(key_kind) },
            { TSRA_KEY_PROP_ID_BIT_LEN, &bits, sizeof(bits) },
            { TSRA_KEY_PROP_ID_SESSION, &is_session, sizeof(is_session) },
            { TSRA_KEY_PROP_ID_ENCRYPT, &can_encrypt, sizeof(can_encrypt) },
            { TSRA_KEY_PROP_ID_DECRYPT, &can_decrypt, sizeof(can_decrypt) },
        };

        tsra_key_prop_list prop_list{ props.data(), static_cast<uint32_t>(props.size()) };

        auto_key key;
        auto err = tsra_key_gen(session, &keygen_algo, &prop_list, key.get_ptr());

        ASSERT_EQ(err, TSRA_STATUS_KEY_CLASS_NOT_SPECIFIED);
        ASSERT_EQ(key.get(), 0u);
    });
}

/// verifies AES key generation rejects missing required BIT_LEN property
TEST_F(tsra_aes_keygen, aes_key_gen_missing_bit_len_property_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        tsra_algo keygen_algo{};
        keygen_algo.id = TSRA_ALGO_ID_AES_KEY_GEN;
        keygen_algo.params = nullptr;
        keygen_algo.len = 0;

        tsra_key_kind key_kind = TSRA_KEY_KIND_AES;
        tsra_key_class key_class = TSRA_KEY_CLASS_SECRET;
        bool is_session = true;
        bool can_encrypt = true;
        bool can_decrypt = true;

        std::vector<tsra_key_prop> props{
            { TSRA_KEY_PROP_ID_KIND, &key_kind, sizeof(key_kind) },
            { TSRA_KEY_PROP_ID_CLASS, &key_class, sizeof(key_class) },
            { TSRA_KEY_PROP_ID_SESSION, &is_session, sizeof(is_session) },
            { TSRA_KEY_PROP_ID_ENCRYPT, &can_encrypt, sizeof(can_encrypt) },
            { TSRA_KEY_PROP_ID_DECRYPT, &can_decrypt, sizeof(can_decrypt) },
        };

        tsra_key_prop_list prop_list{ props.data(), static_cast<uint32_t>(props.size()) };

        auto_key key;
        auto err = tsra_key_gen(session, &keygen_algo, &prop_list, key.get_ptr());

        ASSERT_EQ(err, TSRA_STATUS_PROPERTY_NOT_PRESENT);
        ASSERT_EQ(key.get(), 0u);
    });
}

/// verifies AES key generation rejects non-secret key classes
TEST_F(tsra_aes_keygen, aes_key_gen_invalid_key_class_fails)
{
    part_list_.for_each_session([](tsra_handle session) {
        tsra_algo keygen_algo{};
        keygen_algo.id = TSRA_ALGO_ID_AES_KEY_GEN;
        keygen_algo.params = nullptr;
        keygen_algo.len = 0;

        tsra_key_kind key_kind = TSRA_KEY_KIND_AES;
        uint32_t bits = 256;
        bool is_session = true;
        bool can_encrypt = true;
        bool can_decrypt = true;

        for (tsra_key_class key_class : { TSRA_KEY_CLASS_PUBLIC, TSRA_KEY_CLASS_PRIVATE })
        {
            std::vector<tsra_key_prop> props{
                { TSRA_KEY_PROP_ID_KIND, &key_kind, sizeof(key_kind) },
                { TSRA_KEY_PROP_ID_CLASS, &key_class, sizeof(key_class) },
                { TSRA_KEY_PROP_ID_BIT_LEN, &bits, sizeof(bits) },
                { TSRA_KEY_PROP_ID_SESSION, &is_session, sizeof(is_session) },
                { TSRA_KEY_PROP_ID_ENCRYPT, &can_encrypt, sizeof(can_encrypt) },
                { TSRA_KEY_PROP_ID_DECRYPT, &can_decrypt, sizeof(can_decrypt) },
            };

            tsra_key_prop_list prop_list{ props.data(), static_cast<uint32_t>(props.size()) };

            auto_key key;
            auto err = tsra_key_gen(session, &keygen_algo, &prop_list, key.get_ptr());

            ASSERT_EQ(err, TSRA_STATUS_INVALID_KEY_PROPS);
            ASSERT_EQ(key.get(), 0u);
        }
    });
}

/// verifies AES key unwrap rejects null arguments
TEST_F(tsra_aes_keygen, aes_key_unwrap_rejects_null_arguments)
{
    part_list_.for_each_session([](tsra_handle session) {
        auto_key wrapping_priv_key;
        auto_key wrapping_pub_key;

        auto err = generate_rsa_unwrapping_keypair(
            session,
            wrapping_priv_key.get_ptr(),
            wrapping_pub_key.get_ptr()
        );
        ASSERT_EQ(err, TSRA_STATUS_SUCCESS);
        ASSERT_NE(wrapping_priv_key.get(), 0u);

        tsra_algo_rsa_pkcs_oaep_params oaep_params = build_oaep_sha256_params();

        tsra_algo_rsa_aes_key_wrap_params unwrap_params =
            build_rsa_aes_key_unwrap_params(oaep_params, TSRA_KEY_KIND_AES, 256);

        tsra_algo unwrap_algo = build_rsa_aes_key_unwrap_algo(unwrap_params);

        std::array<uint8_t, 16> dummy_blob{};
        tsra_buffer wrapped_blob_buf{ dummy_blob.data(), static_cast<uint32_t>(dummy_blob.size()) };

        tsra_key_kind key_kind = TSRA_KEY_KIND_AES;
        tsra_key_class key_class = TSRA_KEY_CLASS_SECRET;
        uint32_t bits = 256;
        bool can_encrypt = true;
        bool can_decrypt = true;

        std::vector<tsra_key_prop> props{
            { TSRA_KEY_PROP_ID_KIND, &key_kind, sizeof(key_kind) },
            { TSRA_KEY_PROP_ID_CLASS, &key_class, sizeof(key_class) },
            { TSRA_KEY_PROP_ID_BIT_LEN, &bits, sizeof(bits) },
            { TSRA_KEY_PROP_ID_ENCRYPT, &can_encrypt, sizeof(can_encrypt) },
            { TSRA_KEY_PROP_ID_DECRYPT, &can_decrypt, sizeof(can_decrypt) },
        };

        tsra_key_prop_list prop_list{ props.data(), static_cast<uint32_t>(props.size()) };

        auto_key key;

        err = tsra_key_unwrap(
            nullptr,
            wrapping_priv_key,
            &wrapped_blob_buf,
            &prop_list,
            key.get_ptr()
        );
        ASSERT_EQ(err, TSRA_STATUS_INVALID_ARGUMENT);
        ASSERT_EQ(key.get(), 0u);

        err = tsra_key_unwrap(&unwrap_algo, 0, &wrapped_blob_buf, &prop_list, key.get_ptr());
        ASSERT_EQ(err, TSRA_STATUS_INVALID_HANDLE);
        ASSERT_EQ(key.get(), 0u);

        err = tsra_key_unwrap(&unwrap_algo, wrapping_priv_key, nullptr, &prop_list, key.get_ptr());
        ASSERT_EQ(err, TSRA_STATUS_INVALID_ARGUMENT);
        ASSERT_EQ(key.get(), 0u);

        err = tsra_key_unwrap(
            &unwrap_algo,
            wrapping_priv_key,
            &wrapped_blob_buf,
            nullptr,
            key.get_ptr()
        );
        ASSERT_EQ(err, TSRA_STATUS_INVALID_ARGUMENT);
        ASSERT_EQ(key.get(), 0u);

        err = tsra_key_unwrap(
            &unwrap_algo,
            wrapping_priv_key,
            &wrapped_blob_buf,
            &prop_list,
            nullptr
        );
        ASSERT_EQ(err, TSRA_STATUS_INVALID_ARGUMENT);
    });
}

/// verifies AES key unmask rejects null and malformed arguments
TEST_F(tsra_aes_keygen, aes_key_unmask_rejects_null_arguments)
{
    part_list_.for_each_session([](tsra_handle session) {
        std::array<uint8_t, 16> dummy_masked_blob{};
        tsra_buffer masked_blob_buf{ dummy_masked_blob.data(),
                                     static_cast<uint32_t>(dummy_masked_blob.size()) };

        auto_key key;

        auto err = tsra_key_unmask(session, TSRA_KEY_KIND_AES, nullptr, key.get_ptr());
        ASSERT_EQ(err, TSRA_STATUS_INVALID_ARGUMENT);
        ASSERT_EQ(key.get(), 0u);

        err = tsra_key_unmask(session, TSRA_KEY_KIND_AES, &masked_blob_buf, nullptr);
        ASSERT_EQ(err, TSRA_STATUS_INVALID_ARGUMENT);

        err = tsra_key_unmask(0, TSRA_KEY_KIND_AES, &masked_blob_buf, key.get_ptr());
        ASSERT_EQ(err, TSRA_STATUS_INVALID_HANDLE);
        ASSERT_EQ(key.get(), 0u);

        tsra_buffer null_ptr_nonzero_len_buf{ nullptr, 16 };
        err = tsra_key_unmask(session, TSRA_KEY_KIND_AES, &null_ptr_nonzero_len_buf, key.get_ptr());
        ASSERT_EQ(err, TSRA_STATUS_INVALID_ARGUMENT);
        ASSERT_EQ(key.get(), 0u);

        tsra_buffer valid_ptr_zero_len_buf{ dummy_masked_blob.data(), 0 };
        err = tsra_key_unmask(session, TSRA_KEY_KIND_AES, &valid_ptr_zero_len_buf, key.get_ptr());
        ASSERT_EQ(err, TSRA_STATUS_MASKED_KEY_DECODE_FAILED);
        ASSERT_EQ(key.get(), 0u);
    });
}
