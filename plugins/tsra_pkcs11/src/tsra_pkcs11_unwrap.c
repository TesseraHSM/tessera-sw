// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/*
 * Key import: C_UnwrapKey with CKM_RSA_AES_KEY_WRAP into AES, AES-GCM and
 * AES-XTS keys and into RSA and EC private keys, and the partition's RSA
 * unwrapping key pair that it unwraps with, which C_GenerateKeyPair hands out
 * as objects. Unwrap is the only way a key made outside the token enters it;
 * there is no plaintext import and no C_WrapKey, since no key ever leaves the
 * device. A private key comes with its public key as a second object, which
 * the SDK needs to verify or encrypt with it.
 *
 * The unwrapping key lives on the device for good, so its objects carry no
 * key body: C_UnwrapKey fetches the device key afresh each time and checks
 * that it is still the key the object describes. The pure CK_MECHANISM,
 * template and DER logic is in tsra_pkcs11_unwrap_params.c and, for private
 * keys, tsra_pkcs11_unwrap_private.c; the device calls are in
 * tsra_pkcs11_key.c.
 */

#include "tsra_pkcs11_internal.h"
#include "tsra_pkcs11_key.h"
#include "tsra_pkcs11_unwrap_params.h"
#include "tsra_pkcs11_unwrap_private.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* What C_UnwrapKey reads of the unwrapping key object. */
typedef struct
{
    CK_BYTE modulus[RSA_UNWRAP_MODULUS_BYTES];
    CK_ULONG modulus_len; /* 0 when the object carries none that fits */
} unwrapping_key;

/*
 * The object's policy (tsra_pkcs11_unwrapping_key_check), then its modulus
 * into the `unwrapping_key` at `cctx`. The store runs it on the record it has
 * loaded, so a record rewritten in between cannot pass the policy with one
 * version and name the device key with another.
 */
static CK_RV unwrapping_key_read(void *cctx, tsra_pkcs11_objstore_reader read, void *rctx)
{
    unwrapping_key *k = (unwrapping_key *)cctx;
    CK_RV rv = tsra_pkcs11_unwrapping_key_check(read, rctx);
    if (rv != CKR_OK)
    {
        return rv;
    }
    CK_ATTRIBUTE a = { CKA_MODULUS, k->modulus, sizeof(k->modulus) };
    k->modulus_len = (read(rctx, &a) == CKR_OK) ? a.ulValueLen : 0;
    return CKR_OK;
}

CK_RV tsra_pkcs11_unwrapping_pair_generate(
    tsra_pkcs11_session_t *s,
    uint32_t hsm_session,
    const CK_ATTRIBUTE *pub,
    CK_ULONG pub_count,
    const CK_ATTRIBUTE *priv,
    CK_ULONG priv_count,
    CK_OBJECT_HANDLE *h_pub,
    CK_OBJECT_HANDLE *h_priv
)
{
    if ((s == NULL) || (h_pub == NULL) || (h_priv == NULL))
    {
        return CKR_ARGUMENTS_BAD;
    }
    CK_BBOOL pub_token = CK_FALSE;
    CK_BBOOL priv_token = CK_FALSE;
    CK_RV rv = tsra_pkcs11_unwrapping_pair_check(
        CKM_RSA_PKCS_KEY_PAIR_GEN,
        pub,
        pub_count,
        priv,
        priv_count,
        &pub_token,
        &priv_token
    );
    if ((rv == CKR_OK) && (pub_token || priv_token) && ((s->flags & CKF_RW_SESSION) == 0))
    {
        rv = CKR_SESSION_READ_ONLY;
    }
    if (rv != CKR_OK)
    {
        return rv;
    }

    CK_BYTE *spki = NULL;
    CK_ULONG spki_len = 0;
    CK_ATTRIBUTE *pub_full = NULL;
    CK_ATTRIBUTE *priv_full = NULL;
    CK_OBJECT_HANDLE pub_handle = CK_INVALID_HANDLE;
    rv = tsra_pkcs11_key_unwrapping_pair(hsm_session, NULL, &spki, &spki_len);
    if (rv != CKR_OK)
    {
        goto cleanup;
    }
    tsra_pkcs11_rsa_public key;
    if (!tsra_pkcs11_spki_rsa(spki, spki_len, &key) || (key.n_len != RSA_UNWRAP_MODULUS_BYTES))
    {
        TSRA_PKCS11_LOG("unwrapping key: not an RSA-%u public key", RSA_UNWRAP_KEY_BITS);
        rv = CKR_DEVICE_ERROR;
        goto cleanup;
    }

    /* Both templates are built before either object exists, so a refused
     * public exponent leaves nothing behind. */
    pub_full =
        (CK_ATTRIBUTE *)malloc((pub_count + UNWRAPPING_PAIR_APPENDED_ATTRS) * sizeof(CK_ATTRIBUTE));
    priv_full = (CK_ATTRIBUTE *)malloc(
        (priv_count + UNWRAPPING_PAIR_APPENDED_ATTRS) * sizeof(CK_ATTRIBUTE)
    );
    if ((pub_full == NULL) || (priv_full == NULL))
    {
        rv = CKR_HOST_MEMORY;
        goto cleanup;
    }
    tsra_pkcs11_pair_fill pub_fill;
    tsra_pkcs11_pair_fill priv_fill;
    CK_ULONG n_pub = 0;
    CK_ULONG n_priv = 0;
    rv =
        tsra_pkcs11_unwrapping_half_build(false, pub, pub_count, &key, &pub_fill, pub_full, &n_pub);
    if (rv == CKR_OK)
    {
        rv = tsra_pkcs11_unwrapping_half_build(
            true,
            priv,
            priv_count,
            &key,
            &priv_fill,
            priv_full,
            &n_priv
        );
    }
    if (rv == CKR_OK)
    {
        rv = tsra_pkcs11_store_key(s, pub_full, n_pub, pub_token, NULL, 0, &pub_handle);
    }
    if (rv == CKR_OK)
    {
        rv = tsra_pkcs11_store_key(s, priv_full, n_priv, priv_token, NULL, 0, h_priv);
        if (rv != CKR_OK)
        {
            tsra_pkcs11_discard_key(s, pub_handle);
        }
    }
    if (rv == CKR_OK)
    {
        *h_pub = pub_handle;
        TSRA_PKCS11_LOG(
            "C_GenerateKeyPair: unwrapping key, pub=%lu priv=%lu",
            (unsigned long)*h_pub,
            (unsigned long)*h_priv
        );
    }

cleanup:
    free(spki);
    free(pub_full);
    free(priv_full);
    return rv;
}

/*
 * A handle to the private key of the device's unwrapping key, once that key is
 * shown to be the one whose modulus `obj` carries. Another partition's private
 * key never gets here: its sealed record does not open in this partition. What
 * the comparison still catches is a device key that changed under a kept
 * masking key, or a forged record.
 */
static CK_RV unwrapping_key_handle(
    const tsra_pkcs11_slot_t *slot,
    const unwrapping_key *obj,
    uint32_t *out
)
{
    CK_BYTE *spki = NULL;
    CK_ULONG spki_len = 0;
    uint32_t dev = 0;
    CK_RV rv = tsra_pkcs11_key_unwrapping_pair(slot->hsm_session, &dev, &spki, &spki_len);
    if (rv != CKR_OK)
    {
        return rv;
    }
    rv = tsra_pkcs11_unwrapping_key_match(spki, spki_len, obj->modulus, obj->modulus_len);
    free(spki);
    if (rv != CKR_OK)
    {
        TSRA_PKCS11_LOG("unwrapping_key_match failed: 0x%lx", (unsigned long)rv);
        tsra_pkcs11_key_release(dev);
        return rv;
    }
    *out = dev;
    return CKR_OK;
}

/*
 * The private-key half of C_UnwrapKey, after every check: unwrap the blob
 * with the device key `dev` into the pair `t` names, and store the private
 * key (*phKey) and its companion public key, both with the pair's masked
 * blob, or neither.
 */
static CK_RV unwrap_private(
    tsra_pkcs11_session_t *s,
    uint32_t dev,
    const tsra_pkcs11_rsa_aes_params *params,
    const tsra_pkcs11_private_target *t,
    const CK_ATTRIBUTE *tmpl,
    CK_ULONG count,
    const CK_BYTE *wrapped,
    CK_ULONG wrapped_len,
    CK_OBJECT_HANDLE *phKey
)
{
    /* The private key is private unless the template says otherwise (see
     * tsra_pkcs11_unwrap_private_build); the scope does not depend on it.
     * Only an absent attribute fails the read and keeps that default:
     * tsra_pkcs11_unwrap_private_check refused a malformed one. */
    CK_BBOOL priv_private = CK_TRUE;
    (void)tsra_pkcs11_tmpl_bool(tsra_pkcs11_tmpl_find(tmpl, count, CKA_PRIVATE), &priv_private);
    CK_BYTE *blob = NULL;
    CK_ULONG blob_len = 0;
    CK_BYTE *spki = NULL;
    CK_ULONG spki_len = 0;
    CK_ATTRIBUTE *priv_full = NULL;
    CK_ATTRIBUTE *pub_full = NULL;
    CK_OBJECT_HANDLE pub_handle = CK_INVALID_HANDLE;
    CK_RV rv = tsra_pkcs11_key_pair_unwrap(
        dev,
        params->hash,
        params->aes_key_bits,
        t->key_type,
        t->rsa_bits,
        t->curve,
        t->usage,
        tsra_pkcs11_key_scope_props(t->token, priv_private),
        wrapped,
        wrapped_len,
        &blob,
        &blob_len,
        &spki,
        &spki_len
    );
    if (rv != CKR_OK)
    {
        goto cleanup;
    }
    priv_full = (CK_ATTRIBUTE *)malloc((count + UNWRAP_PRIV_APPENDED_ATTRS) * sizeof(CK_ATTRIBUTE));
    pub_full = (CK_ATTRIBUTE *)malloc(UNWRAP_PUB_ATTRS * sizeof(CK_ATTRIBUTE));
    if ((priv_full == NULL) || (pub_full == NULL))
    {
        rv = CKR_HOST_MEMORY;
        goto cleanup;
    }
    /* `fill` and `spki` back the built values until the store has copied them. */
    tsra_pkcs11_private_fill fill;
    CK_ULONG priv_n = 0;
    CK_ULONG pub_n = 0;
    rv = tsra_pkcs11_unwrap_private_build(
        t,
        tmpl,
        count,
        spki,
        spki_len,
        &fill,
        priv_full,
        &priv_n,
        pub_full,
        &pub_n
    );
    if (rv != CKR_OK)
    {
        TSRA_PKCS11_LOG(
            "C_UnwrapKey: building the pair's objects failed: 0x%lx",
            (unsigned long)rv
        );
        goto cleanup;
    }
    /* Both objects carry the pair's masked blob, as a generated pair's do:
     * the SDK verifies and encrypts only with a device handle. */
    rv = tsra_pkcs11_store_key(s, pub_full, pub_n, t->token, blob, blob_len, &pub_handle);
    if (rv != CKR_OK)
    {
        goto cleanup;
    }
    rv = tsra_pkcs11_store_key(s, priv_full, priv_n, t->token, blob, blob_len, phKey);
    if (rv != CKR_OK)
    {
        tsra_pkcs11_discard_key(s, pub_handle);
        goto cleanup;
    }
    TSRA_PKCS11_LOG(
        "C_UnwrapKey: key type %lu, priv=%lu pub=%lu (blob %lu bytes)",
        (unsigned long)t->key_type,
        (unsigned long)*phKey,
        (unsigned long)pub_handle,
        (unsigned long)blob_len
    );

cleanup:
    if (blob != NULL)
    {
        tsra_pkcs11_wipe(blob, blob_len);
        free(blob);
    }
    free(spki);
    free(priv_full);
    free(pub_full);
    return rv;
}

CK_RV C_UnwrapKey(
    CK_SESSION_HANDLE hSession,
    CK_MECHANISM_PTR pMechanism,
    CK_OBJECT_HANDLE hUnwrappingKey,
    CK_BYTE_PTR pWrappedKey,
    CK_ULONG ulWrappedKeyLen,
    CK_ATTRIBUTE_PTR pTemplate,
    CK_ULONG ulAttributeCount,
    CK_OBJECT_HANDLE_PTR phKey
)
{
    if (!g_tsra_pkcs11.initialized)
    {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    tsra_pkcs11_lock();
    tsra_pkcs11_session_t *s = tsra_pkcs11_session_lookup(hSession);
    if (s == NULL)
    {
        tsra_pkcs11_unlock();
        return CKR_SESSION_HANDLE_INVALID;
    }
    /* Precedence: bad handle, arguments, mechanism and its parameter, login
     * state, the unwrapping key, then the template and the blob's length. */
    tsra_pkcs11_rsa_aes_params params = { 0, 0 };
    CK_RV rv = CKR_ARGUMENTS_BAD;
    if ((phKey != NULL_PTR) && ((pWrappedKey != NULL_PTR) || (ulWrappedKeyLen == 0)) &&
        ((pTemplate != NULL_PTR) || (ulAttributeCount == 0)))
    {
        rv = tsra_pkcs11_unwrap_params_check(pMechanism, &params);
    }
    tsra_pkcs11_slot_t *slot = &g_tsra_pkcs11.slots[s->slot];
    if ((rv == CKR_OK) && (!slot->user_logged_in || (slot->hsm_session == 0)))
    {
        rv = CKR_USER_NOT_LOGGED_IN; /* unwrapping needs the device session */
    }
    unwrapping_key obj = { { 0 }, 0 };
    if (rv == CKR_OK)
    {
        /* The policy and the modulus come from one read of the object
         * (unwrapping_key_read). It carries no masked blob, so the sizing call
         * is the whole read. */
        CK_ULONG body_len = 0;
        rv = g_tsra_pkcs11.store.ops->get_key_body(
            g_tsra_pkcs11.store.ctx,
            s->slot,
            CK_TRUE,
            hUnwrappingKey,
            NULL,
            &body_len,
            unwrapping_key_read,
            &obj
        );
        if (rv == CKR_OBJECT_HANDLE_INVALID)
        {
            rv = CKR_UNWRAPPING_KEY_HANDLE_INVALID; /* the handle names the unwrapping key here */
        }
    }
    /* A private-key template, or one naming an RSA or EC key without a class,
     * takes the key pair path, whose check reports the missing class; any
     * other is judged as a secret key's, which refuses another class and an
     * over-long template before it reads one. A failed read (absent or
     * malformed) leaves CK_UNAVAILABLE_INFORMATION: both checks run
     * tsra_pkcs11_attr_check on every attribute and refuse a malformed one. */
    CK_OBJECT_CLASS cls = CK_UNAVAILABLE_INFORMATION;
    CK_KEY_TYPE kt = CK_UNAVAILABLE_INFORMATION;
    if ((rv == CKR_OK) && (ulAttributeCount <= TEMPLATE_MAX_ATTRS))
    {
        (void)tsra_pkcs11_tmpl_ulong(
            tsra_pkcs11_tmpl_find(pTemplate, ulAttributeCount, CKA_CLASS),
            &cls
        );
        (void)tsra_pkcs11_tmpl_ulong(
            tsra_pkcs11_tmpl_find(pTemplate, ulAttributeCount, CKA_KEY_TYPE),
            &kt
        );
    }
    bool pair = (cls == CKO_PRIVATE_KEY) ||
                ((cls == CK_UNAVAILABLE_INFORMATION) && ((kt == CKK_RSA) || (kt == CKK_EC)));
    /* Holds the template that is stored, so it must stay put until then. */
    tsra_pkcs11_unwrap_target target;
    tsra_pkcs11_private_target ptarget;
    memset(&target, 0, sizeof(target));
    memset(&ptarget, 0, sizeof(ptarget));
    if ((rv == CKR_OK) && pair)
    {
        const char *why = NULL;
        rv = tsra_pkcs11_unwrap_private_check(
            pTemplate,
            ulAttributeCount,
            ulWrappedKeyLen,
            &ptarget,
            &why
        );
        if (why != NULL)
        {
            TSRA_PKCS11_LOG("C_UnwrapKey: template refused: %s", why);
        }
    }
    else if (rv == CKR_OK)
    {
        rv = tsra_pkcs11_unwrap_check_template(
            pTemplate,
            ulAttributeCount,
            ulWrappedKeyLen,
            &target
        );
    }
    if ((rv == CKR_OK) && (pair ? ptarget.token : target.token) &&
        ((s->flags & CKF_RW_SESSION) == 0))
    {
        rv = CKR_SESSION_READ_ONLY;
    }
    if (rv != CKR_OK)
    {
        tsra_pkcs11_unlock();
        return rv;
    }

    uint32_t dev = 0;
    CK_BYTE *blob = NULL;
    CK_ULONG blob_len = 0;
    CK_ATTRIBUTE *full = NULL;
    rv = unwrapping_key_handle(slot, &obj, &dev);
    if (rv != CKR_OK)
    {
        goto cleanup;
    }
    if (pair)
    {
        rv = unwrap_private(
            s,
            dev,
            &params,
            &ptarget,
            pTemplate,
            ulAttributeCount,
            pWrappedKey,
            ulWrappedKeyLen,
            phKey
        );
        goto cleanup;
    }
    /* The unwrapped key is private unless the template says otherwise (see
     * tsra_pkcs11_keygen_build_template); the scope does not depend on it.
     * Only an absent attribute fails the read and keeps that default:
     * tsra_pkcs11_unwrap_check_template refused a malformed one. */
    CK_BBOOL priv = CK_TRUE;
    (void
    )tsra_pkcs11_tmpl_bool(tsra_pkcs11_tmpl_find(target.tmpl, target.count, CKA_PRIVATE), &priv);
    rv = tsra_pkcs11_key_aes_unwrap(
        dev,
        params.hash,
        params.aes_key_bits,
        target.policy->kind,
        (uint32_t)(target.value_len * CHAR_BIT),
        tsra_pkcs11_key_scope_props(target.token, priv),
        pWrappedKey,
        ulWrappedKeyLen,
        &blob,
        &blob_len
    );
    if (rv != CKR_OK)
    {
        goto cleanup;
    }
    full = (CK_ATTRIBUTE *)malloc((target.count + KEYGEN_APPENDED_ATTRS) * sizeof(CK_ATTRIBUTE));
    if (full == NULL)
    {
        rv = CKR_HOST_MEMORY;
        goto cleanup;
    }
    tsra_pkcs11_keygen_fill fill;
    CK_ULONG n = 0;
    rv = tsra_pkcs11_keygen_build_template(
        target.policy,
        target.tmpl,
        target.count,
        false,
        &fill,
        full,
        &n
    );
    if (rv == CKR_OK)
    {
        rv = tsra_pkcs11_store_key(s, full, n, target.token, blob, blob_len, phKey);
    }
    if (rv == CKR_OK)
    {
        TSRA_PKCS11_LOG(
            "C_UnwrapKey: kind %d, %lu bytes, obj=%lu (blob %lu bytes)",
            (int)target.policy->kind,
            (unsigned long)target.value_len,
            (unsigned long)*phKey,
            (unsigned long)blob_len
        );
    }

cleanup:
    tsra_pkcs11_key_release(dev);
    if (blob != NULL)
    {
        tsra_pkcs11_wipe(blob, blob_len);
        free(blob);
    }
    free(full);
    tsra_pkcs11_unlock();
    return rv;
}
