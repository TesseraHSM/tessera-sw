// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

/// Helpers for the EC tests: key-pair generation with the usual templates,
/// the public point, and the sign and verify calls with the two-call (probe,
/// then fill) discipline, one-shot and multi-part.

#include <algorithm>
#include <cstring>
#include <vector>

#include "utils/module.hpp"

/// DER around an EC point: the OCTET STRING tag, then the length in one byte
/// up to kDerShortMax, or kDerLen1 and one length byte beyond (enough for every
/// point here), so a header of kDerHeaderShort or kDerHeaderLong bytes.
constexpr CK_BYTE kDerOctetString = 0x04;
constexpr size_t kDerShortMax = 0x7f;
constexpr CK_BYTE kDerLen1 = 0x81;
constexpr size_t kDerHeaderShort = 2;
constexpr size_t kDerHeaderLong = 3;
/// The first byte of an uncompressed point.
constexpr CK_BYTE kEcUncompressed = 0x04;

/// One curve: its CKA_EC_PARAMS (the DER named-curve OID), its OpenSSL group
/// name, and the length of a coordinate, and so of r and of s.
struct EcCurve
{
    const char *name;
    std::vector<CK_BYTE> params;
    size_t coord;
};

/// The three curves the device generates keys on.
inline const std::vector<EcCurve> &ec_curves()
{
    static const std::vector<EcCurve> curves = {
        { "P-256", { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 }, 32 },
        { "P-384", { 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22 }, 48 },
        { "P-521", { 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23 }, 66 },
    };
    return curves;
}

/// Generate an EC key pair on `curve` whose private key signs (`sign`) or
/// derives, with explicit CKA_TOKEN on both halves and CKA_PRIVATE `priv` on
/// the private key (the public key stays public). Both halves get `label`.
inline CK_RV gen_ec_pair(
    CK_SESSION_HANDLE s,
    const EcCurve &curve,
    bool sign,
    CK_BBOOL token,
    CK_BBOOL priv,
    const char *label,
    CK_OBJECT_HANDLE *pub,
    CK_OBJECT_HANDLE *prv
)
{
    CK_MECHANISM mech = { CKM_EC_KEY_PAIR_GEN, nullptr, 0 };
    CK_BBOOL yes = CK_TRUE;
    CK_ULONG label_len = static_cast<CK_ULONG>(std::strlen(label));
    CK_ATTRIBUTE pub_tmpl[] = {
        { CKA_EC_PARAMS, const_cast<CK_BYTE *>(curve.params.data()), curve.params.size() },
        { CKA_TOKEN, &token, sizeof(token) },
        { CKA_LABEL, const_cast<char *>(label), label_len },
    };
    CK_ATTRIBUTE priv_tmpl[] = {
        { static_cast<CK_ATTRIBUTE_TYPE>(sign ? CKA_SIGN : CKA_DERIVE), &yes, sizeof(yes) },
        { CKA_TOKEN, &token, sizeof(token) },
        { CKA_PRIVATE, &priv, sizeof(priv) },
        { CKA_LABEL, const_cast<char *>(label), label_len },
    };
    return p11()->C_GenerateKeyPair(s, &mech, pub_tmpl, 3, priv_tmpl, 4, pub, prv);
}

/// A P-256 signing pair of private session objects (the common case).
inline CK_RV gen_p256(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE *pub, CK_OBJECT_HANDLE *prv)
{
    return gen_ec_pair(s, ec_curves()[0], true, CK_FALSE, CK_TRUE, "ec", pub, prv);
}

/// The uncompressed point inside a public key's CKA_EC_POINT, a DER OCTET
/// STRING; empty when the attribute is missing or not exactly that.
inline std::vector<CK_BYTE> ec_point(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE pub)
{
    std::vector<CK_BYTE> der;
    if ((get_bytes(s, pub, CKA_EC_POINT, der) != CKR_OK) || (der.size() < kDerHeaderShort) ||
        (der[0] != kDerOctetString))
    {
        return {};
    }
    size_t header = (der[1] == kDerLen1) ? kDerHeaderLong : kDerHeaderShort;
    if (der.size() < header)
    {
        return {};
    }
    size_t len = (header == kDerHeaderLong) ? der[2] : der[1];
    if ((header + len) != der.size())
    {
        return {};
    }
    return std::vector<CK_BYTE>(der.begin() + header, der.end());
}

/// One-shot sign: init, probe the length, then fill. `sig` is sized to the
/// bytes written.
inline CK_RV sign_oneshot(
    CK_SESSION_HANDLE s,
    CK_MECHANISM_TYPE mech,
    CK_OBJECT_HANDLE key,
    const std::vector<CK_BYTE> &in,
    std::vector<CK_BYTE> &sig
)
{
    CK_MECHANISM m = { mech, nullptr, 0 };
    CK_RV rv = p11()->C_SignInit(s, &m, key);
    if (rv != CKR_OK)
    {
        return rv;
    }
    CK_BYTE_PTR in_ptr = const_cast<CK_BYTE_PTR>(in.data());
    CK_ULONG need = 0;
    rv = p11()->C_Sign(s, in_ptr, static_cast<CK_ULONG>(in.size()), nullptr, &need);
    if (rv != CKR_OK)
    {
        return rv;
    }
    sig.assign(need, 0);
    CK_ULONG len = need;
    rv = p11()->C_Sign(s, in_ptr, static_cast<CK_ULONG>(in.size()), sig.data(), &len);
    sig.resize((rv == CKR_OK) ? len : 0);
    return rv;
}

/// Parts of `chunk` bytes covering `n` bytes (none for an empty message).
inline std::vector<size_t> chunks(size_t n, size_t chunk)
{
    std::vector<size_t> out;
    for (size_t off = 0; off < n; off += chunk)
    {
        out.push_back(std::min(chunk, n - off));
    }
    return out;
}

/// Feed `in` to an initialised sign (`sign`) or verify operation in parts of
/// the sizes in `parts`, empty parts included, then finish it: a sign probes
/// the length and fills `sig`, a verify checks `sig`. The parts must cover
/// `in`.
inline CK_RV run_parts(
    CK_SESSION_HANDLE s,
    bool sign,
    const std::vector<CK_BYTE> &in,
    const std::vector<size_t> &parts,
    std::vector<CK_BYTE> &sig
)
{
    size_t off = 0;
    CK_RV rv = CKR_OK;
    for (size_t n : parts)
    {
        CK_BYTE_PTR p = const_cast<CK_BYTE_PTR>(in.data()) + off;
        rv = sign ? p11()->C_SignUpdate(s, p, static_cast<CK_ULONG>(n))
                  : p11()->C_VerifyUpdate(s, p, static_cast<CK_ULONG>(n));
        if (rv != CKR_OK)
        {
            return rv;
        }
        off += n;
    }
    if (off != in.size())
    {
        return CKR_GENERAL_ERROR; /* a test bug: the parts miss bytes */
    }
    if (!sign)
    {
        return p11()->C_VerifyFinal(s, sig.data(), static_cast<CK_ULONG>(sig.size()));
    }
    CK_ULONG need = 0;
    rv = p11()->C_SignFinal(s, nullptr, &need);
    if (rv != CKR_OK)
    {
        return rv;
    }
    sig.assign(need, 0);
    rv = p11()->C_SignFinal(s, sig.data(), &need);
    sig.resize((rv == CKR_OK) ? need : 0);
    return rv;
}

/// Multi-part sign of `in` in `parts`.
inline CK_RV sign_parts(
    CK_SESSION_HANDLE s,
    CK_MECHANISM_TYPE mech,
    CK_OBJECT_HANDLE key,
    const std::vector<CK_BYTE> &in,
    const std::vector<size_t> &parts,
    std::vector<CK_BYTE> &sig
)
{
    CK_MECHANISM m = { mech, nullptr, 0 };
    CK_RV rv = p11()->C_SignInit(s, &m, key);
    return (rv == CKR_OK) ? run_parts(s, true, in, parts, sig) : rv;
}

/// Multi-part sign: init, `in` fed in parts of `chunk` bytes (none at all
/// for an empty message), then the final call, probed first.
inline CK_RV sign_multipart(
    CK_SESSION_HANDLE s,
    CK_MECHANISM_TYPE mech,
    CK_OBJECT_HANDLE key,
    const std::vector<CK_BYTE> &in,
    size_t chunk,
    std::vector<CK_BYTE> &sig
)
{
    return sign_parts(s, mech, key, in, chunks(in.size(), chunk), sig);
}

/// One-shot verify.
inline CK_RV verify_oneshot(
    CK_SESSION_HANDLE s,
    CK_MECHANISM_TYPE mech,
    CK_OBJECT_HANDLE key,
    const std::vector<CK_BYTE> &in,
    const std::vector<CK_BYTE> &sig
)
{
    CK_MECHANISM m = { mech, nullptr, 0 };
    CK_RV rv = p11()->C_VerifyInit(s, &m, key);
    if (rv != CKR_OK)
    {
        return rv;
    }
    return p11()->C_Verify(
        s,
        const_cast<CK_BYTE_PTR>(in.data()),
        static_cast<CK_ULONG>(in.size()),
        const_cast<CK_BYTE_PTR>(sig.data()),
        static_cast<CK_ULONG>(sig.size())
    );
}

/// Multi-part verify of `sig` over `in` in `parts`.
inline CK_RV verify_parts(
    CK_SESSION_HANDLE s,
    CK_MECHANISM_TYPE mech,
    CK_OBJECT_HANDLE key,
    const std::vector<CK_BYTE> &in,
    const std::vector<size_t> &parts,
    std::vector<CK_BYTE> sig
)
{
    CK_MECHANISM m = { mech, nullptr, 0 };
    CK_RV rv = p11()->C_VerifyInit(s, &m, key);
    return (rv == CKR_OK) ? run_parts(s, false, in, parts, sig) : rv;
}

/// Multi-part verify in parts of `chunk` bytes.
inline CK_RV verify_multipart(
    CK_SESSION_HANDLE s,
    CK_MECHANISM_TYPE mech,
    CK_OBJECT_HANDLE key,
    const std::vector<CK_BYTE> &in,
    size_t chunk,
    const std::vector<CK_BYTE> &sig
)
{
    return verify_parts(s, mech, key, in, chunks(in.size(), chunk), sig);
}

/// The OpenSSL digest of a hashing ECDSA mechanism; nullptr for CKM_ECDSA.
inline const char *ecdsa_md(CK_MECHANISM_TYPE mech)
{
    switch (mech)
    {
    case CKM_ECDSA_SHA1:
        return "SHA1";
    case CKM_ECDSA_SHA256:
        return "SHA256";
    case CKM_ECDSA_SHA384:
        return "SHA384";
    case CKM_ECDSA_SHA512:
        return "SHA512";
    default:
        return nullptr;
    }
}
