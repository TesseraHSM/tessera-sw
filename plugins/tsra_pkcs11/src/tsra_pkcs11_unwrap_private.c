// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/*
 * C_UnwrapKey into a private key (see tsra_pkcs11_unwrap_private.h). The
 * secret-key targets and the CKM_RSA_AES_KEY_WRAP parameters are in
 * tsra_pkcs11_unwrap_params.c, the device call in tsra_pkcs11_key.c and the
 * entry point in tsra_pkcs11_unwrap.c.
 */

#include "tsra_pkcs11_unwrap_private.h"
#include "tsra_pkcs11_key.h"
#include "tsra_pkcs11_template.h"
#include "tsra_pkcs11_unwrap_params.h"

#include <limits.h>
#include <stddef.h>
#include <string.h>

/* The content lengths of the fixed PKCS#8 fields besides the algorithm OIDs:
 * the INTEGER version (0 for PKCS#8 and PKCS#1, 1 for SEC 1) and the NULL
 * parameters of rsaEncryption (RFC 5208, RFC 8017 appendix A.1.2, RFC 5915). */
#define DER_VERSION_LEN 1
#define DER_NULL_LEN 0

/* The PKCS#1 RSAPrivateKey components after the modulus, the exponent and the
 * private exponent: the two primes, and the three CRT values. */
#define RSA_PRIMES 2
#define RSA_CRT_VALUES 3

/* The firmware's longest public exponent (key_assurance.rs check_rsa_components). */
#define RSA_MAX_EXPONENT_BYTES 4

/* The unused-bits byte at the start of a BIT STRING's content. */
#define DER_BIT_STRING_UNUSED 1

/* RFC 5649 pads its input to whole 8-byte semiblocks before it adds
 * AES_KWP_OVERHEAD. */
#define AES_KWP_SEMIBLOCK 8

_Static_assert(
    (RSA_UNWRAP_MODULUS_BYTES % AES_KWP_SEMIBLOCK) == 0,
    "every blob length is a whole number of semiblocks"
);

/* The RSA sizes the device unwraps, smallest first. */
static const CK_ULONG RSA_SIZES[] = { RSA_MIN_KEY_BITS, RSA_MID_KEY_BITS, RSA_MAX_KEY_BITS };

/* The usages of a private key, each with the public key's counterpart. A
 * device key pair has exactly one of them. */
static const struct
{
    CK_ATTRIBUTE_TYPE priv;
    CK_ATTRIBUTE_TYPE pub;
} USAGES[] = {
    { CKA_SIGN, CKA_VERIFY },
    { CKA_DECRYPT, CKA_ENCRYPT },
    { CKA_SIGN_RECOVER, CKA_VERIFY_RECOVER },
    { CKA_UNWRAP, CKA_WRAP },
    { CKA_DERIVE, CKA_DERIVE },
};

#define USAGE_COUNT (sizeof(USAGES) / sizeof(USAGES[0]))

/* The public values an RSA private key repeats: the modulus and the public
 * exponent (an EC private key repeats one, CKA_EC_PARAMS). */
#define PRIV_PUBLIC_VALUES 2
/* The public key's attributes a template may add: CKA_LABEL. */
#define PUB_TEMPLATE_ATTRS 1

/*
 * The PKCS#8 length of an RSA key of `k` modulus bytes with every component at
 * its shortest or its `longest` DER encoding the firmware takes. An INTEGER
 * holds its magnitude and, when the top bit is set, a zero byte in front. The
 * modulus has exactly `k` bytes and so, as n = p * q and neither exceeds half
 * of it, each prime exactly half; the exponent has one to four; the private
 * exponent is below the modulus and the CRT values below a prime.
 */
static CK_ULONG rsa_pkcs8_len(CK_ULONG k, bool longest)
{
    CK_ULONG half = k / RSA_PRIMES;
    CK_ULONG sign = longest ? 1 : 0;
    CK_ULONG e = longest ? (RSA_MAX_EXPONENT_BYTES + 1) : 1;
    CK_ULONG d = longest ? (k + 1) : 1;
    CK_ULONG crt = longest ? (half + 1) : 1;
    CK_ULONG pkcs1 = tsra_pkcs11_der_size(DER_VERSION_LEN) + tsra_pkcs11_der_size(k + sign) +
                     tsra_pkcs11_der_size(e) + tsra_pkcs11_der_size(d) +
                     (RSA_PRIMES * tsra_pkcs11_der_size(half + sign)) +
                     (RSA_CRT_VALUES * tsra_pkcs11_der_size(crt));
    CK_ULONG alg = tsra_pkcs11_der_size(
        tsra_pkcs11_der_size(OID_RSA_ENCRYPTION_LEN) + tsra_pkcs11_der_size(DER_NULL_LEN)
    );
    return tsra_pkcs11_der_size(
        tsra_pkcs11_der_size(DER_VERSION_LEN) + alg +
        tsra_pkcs11_der_size(tsra_pkcs11_der_size(pkcs1))
    );
}

/*
 * The PKCS#8 length of an EC key on `curve` as the firmware takes it: a SEC 1
 * key with its version, the scalar as long as the order, and the uncompressed
 * public point in [1], and the named curve in the algorithm.
 */
static CK_ULONG ec_pkcs8_len(tsra_pkcs11_ec_curve_t curve)
{
    CK_ULONG oid_len = 0;
    /* Only the length is wanted, and the caller passes supported curves only. */
    (void)tsra_pkcs11_ec_curve_params(curve, &oid_len);
    CK_ULONG coord = tsra_pkcs11_ec_coord_len(curve);
    CK_ULONG point = tsra_pkcs11_ec_point_len(curve);
    CK_ULONG sec1 = tsra_pkcs11_der_size(DER_VERSION_LEN) + tsra_pkcs11_der_size(coord) +
                    tsra_pkcs11_der_size(tsra_pkcs11_der_size(DER_BIT_STRING_UNUSED + point));
    CK_ULONG alg = tsra_pkcs11_der_size(tsra_pkcs11_der_size(OID_EC_PUBLIC_KEY_LEN) + oid_len);
    return tsra_pkcs11_der_size(
        tsra_pkcs11_der_size(DER_VERSION_LEN) + alg +
        tsra_pkcs11_der_size(tsra_pkcs11_der_size(sec1))
    );
}

/* The blob carrying a PKCS#8 key of `len` bytes. */
static CK_ULONG blob_len(CK_ULONG len)
{
    CK_ULONG padded = ((len + AES_KWP_SEMIBLOCK - 1) / AES_KWP_SEMIBLOCK) * AES_KWP_SEMIBLOCK;
    return RSA_UNWRAP_MODULUS_BYTES + padded + AES_KWP_OVERHEAD;
}

CK_RV tsra_pkcs11_private_blob_size(
    CK_KEY_TYPE key_type,
    CK_ULONG wrapped_len,
    CK_ULONG *rsa_bits,
    tsra_pkcs11_ec_curve_t *curve
)
{
    if ((rsa_bits == NULL) || (curve == NULL) || ((key_type != CKK_RSA) && (key_type != CKK_EC)))
    {
        return CKR_ARGUMENTS_BAD;
    }
    *rsa_bits = 0;
    *curve = TSRA_PKCS11_CURVE_NONE;
    if (key_type == CKK_EC)
    {
        for (int c = TSRA_PKCS11_CURVE_P256; c <= TSRA_PKCS11_CURVE_P521; c++)
        {
            if (blob_len(ec_pkcs8_len((tsra_pkcs11_ec_curve_t)c)) == wrapped_len)
            {
                *curve = (tsra_pkcs11_ec_curve_t)c;
                return CKR_OK;
            }
        }
        return CKR_WRAPPED_KEY_LEN_RANGE;
    }
    if ((wrapped_len % AES_KWP_SEMIBLOCK) != 0)
    {
        return CKR_WRAPPED_KEY_LEN_RANGE;
    }
    CK_ULONG below = 0; /* the longest blob of the size below */
    for (size_t i = 0; i < (sizeof(RSA_SIZES) / sizeof(RSA_SIZES[0])); i++)
    {
        CK_ULONG k = RSA_SIZES[i] / CHAR_BIT;
        CK_ULONG lo = blob_len(rsa_pkcs8_len(k, false));
        CK_ULONG hi = blob_len(rsa_pkcs8_len(k, true));
        if ((wrapped_len > below) && (wrapped_len >= lo) && (wrapped_len <= hi))
        {
            *rsa_bits = RSA_SIZES[i];
            return CKR_OK;
        }
        below = hi;
    }
    return CKR_WRAPPED_KEY_LEN_RANGE;
}

/* Whether `t` is a public value the blob, not the template, sets. */
static bool is_public_value(CK_ATTRIBUTE_TYPE t)
{
    return (t == CKA_MODULUS) || (t == CKA_MODULUS_BITS) || (t == CKA_PUBLIC_EXPONENT) ||
           (t == CKA_EC_POINT) || (t == CKA_PUBLIC_KEY_INFO);
}

/* The per-attribute half of tsra_pkcs11_unwrap_private_check for tmpl[i];
 * `out` and `priv` collect what the checks over the whole template need. */
static CK_RV check_attr(
    const CK_ATTRIBUTE *tmpl,
    CK_ULONG i,
    tsra_pkcs11_private_target *out,
    CK_BBOOL *priv,
    const char **why
)
{
    const CK_ATTRIBUTE *a = &tmpl[i];
    CK_RV rv = tsra_pkcs11_attr_check(a);
    if (rv != CKR_OK)
    {
        return rv;
    }
    if (tsra_pkcs11_tmpl_find(tmpl, i, a->type) != NULL)
    {
        *why = "an attribute is repeated";
        return CKR_TEMPLATE_INCONSISTENT;
    }
    if (tsra_pkcs11_attr_is_token_set(a))
    {
        return CKR_ATTRIBUTE_READ_ONLY;
    }
    if (tsra_pkcs11_attr_is_key_material(a->type) || is_public_value(a->type))
    {
        *why = "an unwrapped key takes its key material and public values from the blob";
        return CKR_TEMPLATE_INCONSISTENT;
    }
    if ((a->type == CKA_ALLOWED_MECHANISMS) && !tsra_pkcs11_allowed_mechs_ok(a))
    {
        return CKR_ATTRIBUTE_VALUE_INVALID;
    }
    CK_ULONG v = 0;
    CK_BBOOL b = CK_FALSE;
    switch (a->type)
    {
    case CKA_CLASS:
        rv = tsra_pkcs11_tmpl_ulong(a, &v);
        if ((rv == CKR_OK) && (v != CKO_PRIVATE_KEY))
        {
            *why = "the class is not CKO_PRIVATE_KEY";
            rv = CKR_TEMPLATE_INCONSISTENT;
        }
        return rv;
    case CKA_KEY_TYPE:
        rv = tsra_pkcs11_tmpl_ulong(a, &v);
        if ((rv == CKR_OK) && (v != CKK_RSA) && (v != CKK_EC))
        {
            *why = "a private key unwraps only as CKK_RSA or CKK_EC";
            rv = CKR_TEMPLATE_INCONSISTENT;
        }
        out->key_type = v;
        return rv;
    case CKA_SENSITIVE:
    case CKA_EXTRACTABLE:
        rv = tsra_pkcs11_tmpl_bool(a, &b);
        if ((rv == CKR_OK) && ((b != CK_FALSE) != (a->type == CKA_SENSITIVE)))
        {
            /* Device keys only ever exist masked. */
            *why = "the private key must be sensitive and unextractable";
            rv = CKR_TEMPLATE_INCONSISTENT;
        }
        return rv;
    case CKA_ALWAYS_AUTHENTICATE:
        rv = tsra_pkcs11_tmpl_bool(a, &b);
        if ((rv == CKR_OK) && b)
        {
            /* Nothing would enforce it: there is no CKU_CONTEXT_SPECIFIC login. */
            *why = "CKA_ALWAYS_AUTHENTICATE is not supported: the token has no "
                   "context-specific login";
            rv = CKR_ATTRIBUTE_VALUE_INVALID;
        }
        return rv;
    case CKA_TOKEN:
        return tsra_pkcs11_tmpl_bool(a, &out->token);
    case CKA_PRIVATE:
        return tsra_pkcs11_tmpl_bool(a, priv);
    default:
        return CKR_OK; /* usages are judged together below; the rest is stored verbatim */
    }
}

/*
 * The one usage of the private key the template asks for: *usage receives
 * it when exactly one usage is TRUE and the key type allows it there (CKA_SIGN
 * or CKA_DECRYPT for RSA, CKA_SIGN or CKA_DERIVE for EC), else
 * CKR_TEMPLATE_INCONSISTENT.
 */
static CK_RV check_usage(
    const CK_ATTRIBUTE *tmpl,
    CK_ULONG count,
    CK_KEY_TYPE kt,
    CK_ATTRIBUTE_TYPE *usage,
    const char **why
)
{
    CK_ATTRIBUTE_TYPE other = (kt == CKK_RSA) ? CKA_DECRYPT : CKA_DERIVE;
    CK_ULONG on = 0;
    bool foreign = false;
    for (CK_ULONG i = 0; i < count; i++)
    {
        CK_BBOOL b = CK_FALSE;
        if (!tsra_pkcs11_attr_is_usage(tmpl[i].type) ||
            (tsra_pkcs11_tmpl_bool(&tmpl[i], &b) != CKR_OK) || !b)
        {
            continue; /* the shape check passed every usage as one CK_BBOOL */
        }
        on++;
        *usage = tmpl[i].type;
        foreign = foreign || ((tmpl[i].type != CKA_SIGN) && (tmpl[i].type != other));
    }
    if ((on == 1) && !foreign)
    {
        return CKR_OK;
    }
    *why = (kt == CKK_RSA) ? "an RSA private key needs exactly one of CKA_SIGN and CKA_DECRYPT "
                             "TRUE and no other usage: the device key signs or decrypts"
                           : "an EC private key needs exactly one of CKA_SIGN and CKA_DERIVE "
                             "TRUE and no other usage: the device key signs or derives";
    return CKR_TEMPLATE_INCONSISTENT;
}

CK_RV tsra_pkcs11_unwrap_private_check(
    const CK_ATTRIBUTE *tmpl,
    CK_ULONG count,
    CK_ULONG wrapped_len,
    tsra_pkcs11_private_target *out,
    const char **why
)
{
    const char *unused = NULL;
    if (why == NULL)
    {
        why = &unused;
    }
    *why = NULL;
    if (out == NULL)
    {
        return CKR_ARGUMENTS_BAD;
    }
    memset(out, 0, sizeof(*out));
    CK_RV rv = tsra_pkcs11_tmpl_check_bounds(tmpl, count);
    CK_BBOOL priv = CK_TRUE; /* a private key is private unless the template says otherwise */
    for (CK_ULONG i = 0; (rv == CKR_OK) && (i < count); i++)
    {
        rv = check_attr(tmpl, i, out, &priv, why);
    }
    if (rv != CKR_OK)
    {
        return rv;
    }
    if ((tsra_pkcs11_tmpl_find(tmpl, count, CKA_CLASS) == NULL) ||
        (tsra_pkcs11_tmpl_find(tmpl, count, CKA_KEY_TYPE) == NULL))
    {
        return CKR_TEMPLATE_INCOMPLETE;
    }
    if (out->token && !priv)
    {
        /* Only a sealed record guards the attributes that limit the key. */
        *why = "a token private key must be private: the file store seals only private objects";
        return CKR_TEMPLATE_INCONSISTENT;
    }
    rv = check_usage(tmpl, count, out->key_type, &out->usage, why);
    if (rv != CKR_OK)
    {
        return rv;
    }
    const CK_ATTRIBUTE *params = tsra_pkcs11_tmpl_find(tmpl, count, CKA_EC_PARAMS);
    if ((params != NULL) && (out->key_type == CKK_RSA))
    {
        *why = "an RSA key has no CKA_EC_PARAMS";
        return CKR_TEMPLATE_INCONSISTENT;
    }
    /* A value naming no supported curve gets the verdict EC keygen gives it. */
    tsra_pkcs11_ec_curve_t named = TSRA_PKCS11_CURVE_NONE;
    if (params != NULL)
    {
        rv = tsra_pkcs11_ec_params_curve(params->pValue, params->ulValueLen, &named);
        if (rv != CKR_OK)
        {
            return rv;
        }
    }
    rv = tsra_pkcs11_private_blob_size(out->key_type, wrapped_len, &out->rsa_bits, &out->curve);
    if (rv != CKR_OK)
    {
        return rv;
    }
    if ((params != NULL) && (named != out->curve))
    {
        *why = "CKA_EC_PARAMS names another curve than the wrapped key's";
        return CKR_TEMPLATE_INCONSISTENT;
    }
    return CKR_OK;
}

CK_RV tsra_pkcs11_unwrap_private_build(
    const tsra_pkcs11_private_target *t,
    const CK_ATTRIBUTE *tmpl,
    CK_ULONG count,
    const CK_BYTE *spki,
    CK_ULONG spki_len,
    tsra_pkcs11_private_fill *fill,
    CK_ATTRIBUTE *priv_full,
    CK_ULONG *priv_n,
    CK_ATTRIBUTE *pub_full,
    CK_ULONG *pub_n
)
{
    if ((t == NULL) || (spki == NULL) || (fill == NULL) || (priv_full == NULL) ||
        (priv_n == NULL) || (pub_full == NULL) || (pub_n == NULL) ||
        ((tmpl == NULL) && (count > 0)) || ((t->key_type != CKK_RSA) && (t->key_type != CKK_EC)))
    {
        return CKR_ARGUMENTS_BAD;
    }
    /* The public values, and the bytes CKA_ID hashes: the modulus, or the
     * uncompressed point. */
    tsra_pkcs11_rsa_public rsa = { NULL, 0, NULL, 0 };
    CK_ULONG params_len = 0;
    const CK_BYTE *params = tsra_pkcs11_ec_curve_params(t->curve, &params_len);
    CK_ULONG point_len = sizeof(fill->point);
    const CK_BYTE *raw = NULL;
    CK_ULONG raw_len = 0;
    if (t->key_type == CKK_RSA)
    {
        if (!tsra_pkcs11_spki_rsa(spki, spki_len, &rsa) || (rsa.n_len != (t->rsa_bits / CHAR_BIT)))
        {
            return CKR_DEVICE_ERROR;
        }
        raw = rsa.n;
        raw_len = rsa.n_len;
    }
    else
    {
        if ((params == NULL) ||
            (tsra_pkcs11_ec_point_from_spki(spki, spki_len, t->curve, fill->point, &point_len) !=
             CKR_OK) ||
            !tsra_pkcs11_ec_point_from_der(fill->point, point_len, t->curve, &raw))
        {
            return CKR_DEVICE_ERROR;
        }
        raw_len = tsra_pkcs11_ec_point_len(t->curve);
    }
    const CK_ATTRIBUTE *id = tsra_pkcs11_tmpl_find(tmpl, count, CKA_ID);
    if (id == NULL)
    {
        CK_RV rv = tsra_pkcs11_digest_oneshot(CKM_SHA_1, raw, raw_len, fill->id);
        if (rv != CKR_OK)
        {
            return rv;
        }
    }
    fill->pub_cls = CKO_PUBLIC_KEY;
    fill->kt = t->key_type;
    fill->btrue = CK_TRUE;
    fill->bfalse = CK_FALSE;
    fill->token = t->token;
    fill->kgm = CK_UNAVAILABLE_INFORMATION;
    fill->bits = t->rsa_bits;
    const CK_ATTRIBUTE id_attr =
        (id != NULL) ? *id : (CK_ATTRIBUTE){ CKA_ID, fill->id, sizeof(fill->id) };
    const CK_ATTRIBUTE pub_values[] = {
        { CKA_MODULUS, (void *)rsa.n, rsa.n_len },
        { CKA_PUBLIC_EXPONENT, (void *)rsa.e, rsa.e_len },
        { CKA_MODULUS_BITS, &fill->bits, sizeof(fill->bits) },
    };
    const CK_ATTRIBUTE ec_params = { CKA_EC_PARAMS, (void *)params, params_len };
    const CK_ATTRIBUTE local = { CKA_LOCAL, &fill->bfalse, sizeof(fill->bfalse) };
    const CK_ATTRIBUTE kgm = { CKA_KEY_GEN_MECHANISM, &fill->kgm, sizeof(fill->kgm) };

    CK_ULONG k = 0;
    for (CK_ULONG i = 0; i < count; i++)
    {
        priv_full[k++] = tmpl[i];
    }
    const CK_ATTRIBUTE priv_defaults[] = {
        { CKA_PRIVATE, &fill->btrue, sizeof(fill->btrue) },
        { CKA_SENSITIVE, &fill->btrue, sizeof(fill->btrue) },
        { CKA_EXTRACTABLE, &fill->bfalse, sizeof(fill->bfalse) },
        id_attr,
    };
    for (size_t i = 0; i < (sizeof(priv_defaults) / sizeof(priv_defaults[0])); i++)
    {
        tsra_pkcs11_tmpl_append(priv_full, &k, tmpl, count, priv_defaults[i]);
    }
    /* The key's own usage is TRUE in the template; the rest are stated FALSE. */
    for (size_t i = 0; i < USAGE_COUNT; i++)
    {
        tsra_pkcs11_tmpl_append(
            priv_full,
            &k,
            tmpl,
            count,
            (CK_ATTRIBUTE){ USAGES[i].priv, &fill->bfalse, sizeof(fill->bfalse) }
        );
    }
    /* Refused by the check as inputs, so always appended; PKCS#11 defines the
     * modulus and the public exponent on an RSA private key too. */
    if (t->key_type == CKK_RSA)
    {
        for (size_t i = 0; i < PRIV_PUBLIC_VALUES; i++)
        {
            priv_full[k++] = pub_values[i];
        }
    }
    else
    {
        tsra_pkcs11_tmpl_append(priv_full, &k, tmpl, count, ec_params);
    }
    const CK_ATTRIBUTE priv_origin[] = {
        local,
        { CKA_ALWAYS_SENSITIVE, &fill->bfalse, sizeof(fill->bfalse) },
        { CKA_NEVER_EXTRACTABLE, &fill->bfalse, sizeof(fill->bfalse) },
        kgm,
    };
    for (size_t i = 0; i < (sizeof(priv_origin) / sizeof(priv_origin[0])); i++)
    {
        priv_full[k++] = priv_origin[i];
    }
    _Static_assert(
        UNWRAP_PRIV_APPENDED_ATTRS ==
            ((sizeof(priv_defaults) / sizeof(priv_defaults[0])) + USAGE_COUNT + PRIV_PUBLIC_VALUES +
             (sizeof(priv_origin) / sizeof(priv_origin[0]))),
        "UNWRAP_PRIV_APPENDED_ATTRS counts what the private key gets besides the template"
    );
    *priv_n = k;

    k = 0;
    const CK_ATTRIBUTE pub_identity[] = {
        { CKA_CLASS, &fill->pub_cls, sizeof(fill->pub_cls) },
        { CKA_KEY_TYPE, &fill->kt, sizeof(fill->kt) },
        { CKA_TOKEN, &fill->token, sizeof(fill->token) },
        { CKA_PRIVATE, &fill->bfalse, sizeof(fill->bfalse) },
        id_attr,
    };
    for (size_t i = 0; i < (sizeof(pub_identity) / sizeof(pub_identity[0])); i++)
    {
        pub_full[k++] = pub_identity[i];
    }
    const CK_ATTRIBUTE *label = tsra_pkcs11_tmpl_find(tmpl, count, CKA_LABEL);
    if (label != NULL)
    {
        pub_full[k++] = *label;
    }
    for (size_t i = 0; i < USAGE_COUNT; i++)
    {
        CK_BBOOL *on = (USAGES[i].priv == t->usage) ? &fill->btrue : &fill->bfalse;
        pub_full[k++] = (CK_ATTRIBUTE){ USAGES[i].pub, on, sizeof(*on) };
    }
    if (t->key_type == CKK_RSA)
    {
        for (size_t i = 0; i < (sizeof(pub_values) / sizeof(pub_values[0])); i++)
        {
            pub_full[k++] = pub_values[i];
        }
    }
    else
    {
        /* Two values, fewer than an RSA key's. */
        pub_full[k++] = ec_params;
        pub_full[k++] = (CK_ATTRIBUTE){ CKA_EC_POINT, fill->point, point_len };
    }
    const CK_ATTRIBUTE pub_origin[] = { local, kgm };
    for (size_t i = 0; i < (sizeof(pub_origin) / sizeof(pub_origin[0])); i++)
    {
        pub_full[k++] = pub_origin[i];
    }
    _Static_assert(
        UNWRAP_PUB_ATTRS == ((sizeof(pub_identity) / sizeof(pub_identity[0])) + PUB_TEMPLATE_ATTRS +
                             USAGE_COUNT + (sizeof(pub_values) / sizeof(pub_values[0])) +
                             (sizeof(pub_origin) / sizeof(pub_origin[0]))),
        "UNWRAP_PUB_ATTRS counts everything the public key gets"
    );
    *pub_n = k;
    return CKR_OK;
}
