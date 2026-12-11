// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "tsra_pkcs11_status.h"

/*
 * The cases use the raw tsra_status integer values (names in the comments)
 * rather than the TSRA_STATUS_* macros, so this file needs no tsra.h and its
 * unit harness links it with a compiler alone. The values are part of the C
 * ABI (api/native) and are stable.
 *
 * The administrative "already provisioned" statuses (PARTITION_ALREADY_PROVISIONED,
 * VAULT_APP_LIMIT_REACHED) do not reach C_Login: the SDK's tsra_part_init
 * answers a provisioned partition with success itself. The conservative
 * mapping here is a fallback should one reach a caller.
 */
CK_RV tsra_pkcs11_ckr_from_tsra_hint(int status, CK_RV invalid_handle)
{
    switch (status)
    {
    case 0: /* SUCCESS */
        return CKR_OK;
    case -1: /* INVALID_ARGUMENT */
    case -3: /* INDEX_OUT_OF_RANGE */
        return CKR_ARGUMENTS_BAD;
    case -2: /* INVALID_HANDLE — names whichever handle the caller passed */
        return invalid_handle;
    case -4: /* BUFFER_TOO_SMALL */
        return CKR_BUFFER_TOO_SMALL;
    case -6: /* RNG_ERROR */
        return CKR_DEVICE_ERROR;
    case -7: /* INVALID_KEY_SIZE */
        return CKR_KEY_SIZE_RANGE;
    case -9:  /* PROPERTY_NOT_PRESENT */
    case -17: /* UNSUPPORTED_PROPERTY */
        return CKR_ATTRIBUTE_TYPE_INVALID;
    case -10: /* KEY_CLASS_NOT_SPECIFIED */
    case -11: /* KEY_KIND_NOT_SPECIFIED */
        return CKR_TEMPLATE_INCOMPLETE;
    case -12: /* INVALID_KEY */
    case -16: /* INVALID_KEY_PROPS */
        return CKR_KEY_HANDLE_INVALID;
    case -13: /* UNSUPPORTED_KEY_KIND */
    case -14: /* UNSUPPORTED_ALGORITHM */
        return CKR_MECHANISM_INVALID;
    case -15: /* INVALID_SIGNATURE */
    case -27: /* ECC_VERIFY_FAILED */
        return CKR_SIGNATURE_INVALID;
    case -19: /* INVALID_TWEAK */
        return CKR_MECHANISM_PARAM_INVALID;
    case -20: /* NOT_FOUND */
        return CKR_OBJECT_HANDLE_INVALID;
    case -23: /* CREDENTIALS_NOT_ESTABLISHED */
    case -25: /* PARTITION_NOT_PROVISIONED */
        return CKR_USER_NOT_LOGGED_IN;
    case -26: /* MASKED_KEY_DECODE_FAILED — the object's stored blob cannot be
               * materialised into a device key (corrupt, or bound to another
               * partition), so the PKCS#11 key it claims to back is unusable. */
        return CKR_KEY_HANDLE_INVALID;
    case -29: /* SESSION_NEEDS_RENEGOTIATION: the SDK could not renegotiate
               * the device session behind the login, even after its retries.
               * With the callbacks C_Login registers, either its restore
               * failed for good (a later call may still restore it), or
               * another process provisioned the partition again through its
               * first login, for which the SDK advances no restore epoch, and
               * only C_Logout and C_Login bring a session back. */
        return CKR_USER_NOT_LOGGED_IN;
    case -21: /* IO_ABORTED */
    case -22: /* IO_ABORT_IN_PROGRESS */
    case -24: /* NONCE_MISMATCH */
    case -30: /* PENDING_KEY_GENERATION */
    case -31: /* KEY_NOT_FOUND */
        /*
         * What a reset, a live migration or a firmware recovery leaves
         * behind. With the recovery callbacks C_Login registers, the SDK
         * retries these where they occur (session open, key operations) and
         * restores the partition in between, five times with a backoff from
         * 400 ms (api/lib/src/resiliency.rs, about 13 s in all). One that
         * reaches the module is a recovery that failed for good: a device
         * failure. Sessions, the login and the objects stay, and the caller
         * may retry the call.
         */
        return CKR_DEVICE_ERROR;
    case -34: /* VAULT_APP_LIMIT_REACHED */
        return CKR_PIN_LOCKED;
    case -35: /* RETRY_EXHAUSTED */
        return CKR_DEVICE_ERROR;
    case -37: /* CANNOT_DELETE_INTERNAL_KEYS */
        return CKR_ACTION_PROHIBITED;
    case -36: /* DEVICE_NOT_READY */
    case -38: /* UNSUPPORTED_API_REVISION */
    case -39: /* DEVICE_NOT_ACCESSIBLE */
        return CKR_DEVICE_ERROR;
    case -40: /* INVALID_CONTEXT_STATE — a streaming crypto context was driven
               * out of order. */
        return CKR_OPERATION_NOT_INITIALIZED;
    case -42: /* INVALID_SESSION: the device session behind the login was
               * closed under the module, which no reset does and the SDK does
               * not retry; a new login opens one, as for -29. */
        return CKR_USER_NOT_LOGGED_IN;
    case -45: /* UNSUPPORTED_KEY_OPERATION */
        return CKR_KEY_FUNCTION_NOT_PERMITTED;
    case -78: /* MASKED_KEY_AUTHENTICATION_FAILED: a tampered or foreign masked
               * blob, as for -26. */
        return CKR_KEY_HANDLE_INVALID;
    default:
        /*
         * Deliberately including the crypto-engine range -46..-77 (CRYPTO_*,
         * e.g. CRYPTO_CPT_GC_UC_ERR_ICV_MISCOMPARE, a GCM tag mismatch). api/lib
         * produces those only from a TBOR command status, and no AES path this
         * module takes issues TBOR: CBC runs over MBOR on the V1 session
         * tsra_sess_open gives it, GCM and XTS over the DDI fast path. So the
         * range would be dead code today, and a GCM tag mismatch arrives as the
         * generic DDI_CMD_FAILURE (-8), indistinguishable from a device fault
         * and reported as CKR_FUNCTION_FAILED; remapping -8 on the GCM decrypt
         * path instead would tell a caller "tampered data" when the device or
         * session died. Revisit once the SDK names the tag check on the fast
         * path.
         */
        return CKR_FUNCTION_FAILED;
    }
}

CK_RV tsra_pkcs11_ckr_from_tsra(int status)
{
    return tsra_pkcs11_ckr_from_tsra_hint(status, CKR_OBJECT_HANDLE_INVALID);
}

/*
 * For a padded decrypt the sizing call returns before any plaintext exists, so
 * the PKCS#7 check (api/lib pkcs7_unpad) runs only in the fill and reports bad
 * padding as INTERNAL_ERROR; for the caller that means the ciphertext is
 * invalid, hence the spec's CKR_ENCRYPTED_DATA_INVALID. A device or DDI
 * command failure never arrives as INTERNAL_ERROR (api/lib maps those to named
 * statuses or DDI_CMD_FAILURE), so the remap cannot hide one; what it could
 * hide is a violated SDK-internal invariant, which is why it is scoped to this
 * single case and why a dedicated SDK status for bad padding would make it
 * exact.
 */
CK_RV tsra_pkcs11_ckr_from_cbc_fill(int status, bool unpad)
{
    if (unpad && (status == -5 /* INTERNAL_ERROR */))
    {
        return CKR_ENCRYPTED_DATA_INVALID;
    }
    return tsra_pkcs11_ckr_from_tsra_hint(status, CKR_KEY_HANDLE_INVALID);
}
