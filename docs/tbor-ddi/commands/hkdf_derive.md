<!--
Copyright (c) Microsoft Corporation.
Licensed under the MIT License.
-->

# HkdfDerive (Opcode 0x1C)

**Handler:** `fw/core/lib/src/ddi/tbor/hkdf_derive.rs`
**Session:** InSession

## Description

Derives key material (AES or HMAC) from a caller-held **masked** ECDH
shared secret (from [`EcdhDerive`](./ecdh_derive.md)) via HKDF
([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869): Extract-then-Expand),
and returns the derived key as a **masked** blob under the requested
scope's masking key.

The HKDF PRF supports SHA-1, SHA-256, SHA-384, and SHA-512. SHA-1 is
available; prefer SHA-2 for new applications.
The PRF is independent of the output key type: HKDF-SHA1 can derive the
existing AES or SHA-2 HMAC keys without adding an HMAC-SHA1 key type.

The device unmasks the input secret **in place** in the request buffer,
checks that its kind is an ECDH shared secret (`Secret256` / `Secret384` /
`Secret521`) carrying the `derive` usage attribute, runs
HKDF-Extract(`salt`, IKM) then HKDF-Expand(PRK, `info`) into scratch,
re-masks the output key under the target scope. IO teardown scrubs the
recovered IKM and derived scratch. This is the TBOR analogue of
MBOR `HkdfDerive`, but re-masking the derived key instead of vaulting it.

An **empty** `salt` selects the RFC 5869 default (all-zero) salt; an empty
`info` omits the context — both are cryptographically exact (HMAC pads a
shorter-than-block key with zeros).

The derived-key blob records the output key kind, `local` usage plus
the requested `key_usage` permissions, the requested scope, and the
platform `{svn, owner}` identity. Key type and usage are independent fields.

Available to **both Crypto-Officer and Crypto-User** sessions.

## Request

### TOC entries

| Offset | Field | Type | Description |
|---|---|---|---|
| 12 | `session_id` | `session_id` (inline) | Session this request is bound to; cross-checked against the SQE-carried session id. |
| 16 | `scope` | `u8` (inline) | [`KeyScope`] whose masking key wraps the derived key. |
| 20 | `hash_algo` | `u8` (inline) | [`HashAlgo`] HKDF hash / HMAC PRF (`0` = SHA-1, `1` = SHA-256, `2` = SHA-384, `3` = SHA-512). |
| 24 | `key_type` | `u8` (inline) | [`KdfKeyType`] output key type (AES-128/192/256 = `10`/`11`/`12`; HMAC-SHA-256/384/512 = `25`/`26`/`27`; variable HMAC-256/384/512 = `30`/`31`/`32`). |
| 28 | `key_length` | `u8` (inline) | Output length in bytes for the `VarHmac*` types; `0` means absent (required for `VarHmac*`, ignored otherwise). |
| 32 | `key_usage` | `u64` (data section) | Required output permissions using the existing `KeyUsage` bits; see [Output Usage](#output-usage). |
| 36 | (padding) | `padding` (0..=3 B) | Places `masked_secret` on a 4-byte boundary from the start of the message. See [Alignment padding](../README.md#alignment-padding). |
| 40 | `masked_secret` | `buffer` (264..=312 B) | The masked ECDH shared secret IKM; unmasked in place. |
| 44 | `salt` | `buffer` (0..=256 B) | Optional HKDF-Extract salt; empty selects the RFC 5869 default salt. |
| 48 | `info` | `buffer` (0..=256 B) | Optional HKDF-Expand context/application info; empty means none. |
| 52 | `key_label` | `buffer` (0..=128 B) | Caller-supplied key label stamped into the derived key's `MaskedKeyMetadata.key_label`; empty for an unlabeled key. |

### Data section

Carries `key_usage`, then alignment padding, the masked secret, the salt,
the info, and the key label.

### Output Usage

The caller supplies `key_usage` independently of `key_type`. Firmware
accepts exactly one supported usage group:

| Key Type | Allowed `key_usage` |
|---|---|
| AES-128 / AES-192 / AES-256 | `ENCRYPT` + `DECRYPT` |
| Fixed or variable HMAC-SHA-256 / HMAC-SHA-384 / HMAC-SHA-512 | `SIGN` + `VERIFY`, or `DERIVE` only |

Empty, partial, mixed, or unknown usage masks are rejected with
`InvalidPermissions`. A derive-only HMAC key grants neither `sign` nor
`verify`, and the `Hmac` command rejects it with `InvalidPermissions`.
No additional key types or key classes are introduced.

This changes output permissions only. HKDF inputs must still be ECDH
shared secrets; a derive-only HMAC output is not accepted as HKDF IKM.

### Attribute selection boundary

`key_usage` uses the seven `KeyUsage` operation bits, not the raw
`HsmVaultKeyAttrs` bit layout. The SDK maps every defined operation bit
(`ENCRYPT`, `DECRYPT`, `SIGN`, `VERIFY`, `DERIVE`, `WRAP`, and `UNWRAP`);
firmware still rejects combinations not listed above.

The other firmware vault attributes do not become caller-selectable merely
because they are present in masked-key metadata:

| Attribute | HKDF handling |
|---|---|
| Key type, length, label | Selected by `key_type`, `key_length`, and `key_label`, subject to their existing validation. |
| Scope / session lifetime | Selected by the separate `scope` field, not by a usage bit. |
| `local` | Set by firmware for the on-device derivation; not caller-selectable. |
| `internal`, legacy `session`, `private`, `modifiable`, `destroyable`, `extractable`, `never_extractable`, `trusted`, `wrap_with_trusted` | Not request fields; retain the HKDF handler's values. In particular, session lifetime is represented by `scope`, not the legacy vault `session` flag. |

At the SDK boundary, `LOCAL`, `SENSITIVE`, and `EXTRACTABLE` are read-only
properties. The C API rejects attempts to specify them in a derivation property
list with `TSRA_STATUS_INVALID_ARGUMENT`. SDK sensitivity and extractability
reporting follows the existing SDK policy; these properties are not direct
copies of every vault attribute.

The low-level TBOR interface supports the derive-only HMAC mode documented
above. The Rust `HsmHkdfAlgo` and C `tsra_key_derive` interfaces currently
accept AES encrypt/decrypt and HMAC sign/verify outputs only. They reject
derive-only HMAC output properties with `InvalidKeyProps` /
`TSRA_STATUS_INVALID_KEY_PROPS`.

Exposing additional vault-policy attributes, or derive-only HMAC outputs
through the SDK, requires an explicit API policy and validation change.
It is not accomplished by forwarding extra raw attribute bits in `key_usage`.

## Response

### TOC entries

| Offset | Field | Type | Description |
|---|---|---|---|
| 12 | (padding) | `padding` (0..=3 B) | Places `masked_key` on a 4-byte boundary from the start of the message. See [Alignment padding](../README.md#alignment-padding). |
| 16 | `masked_key` | `buffer` (248..=360 B) | The derived key, masked (AEAD-GCM-256) under the scope's masking key. |

Remaining TOC entries are `None`, matching the paired request footprint.

### Data section

Carries the masked derived key. The masked length is a 232-byte overhead
plus `okm_len` rounded up to a multiple of 16 bytes,
where `okm_len` is the derived key length (16 / 24 / 32 for AES-128/192/256;
32 / 48 / 64 for HMAC-SHA-256/384/512; `key_length` for `VarHmac*`).

## Errors

| Error | Cause |
|---|---|
| `SessionNotFound` | `session_id` does not refer to an `Active` slot |
| `InvalidArg` | Unknown `hash_algo`, or a non-`Session` scope requested before the partition is `Initialized` |
| `InvalidKeyType` | Unknown / unsupported `key_type`, a `VarHmac*` output with `key_length = 0`, or the input blob is not an ECDH shared secret |
| `InvalidKeyLength` | A `VarHmac*` `key_length` outside the per-variant range (256: 32..=64, 384: 48..=128, 512: 64..=128) |
| `InvalidPermissions` | Output `key_usage` is empty, partial, mixed, unknown, or unsupported for its key type; or the input secret lacks `derive` permission |
| `UnsupportedKeyScope` | The requested target scope's masking key is not provisioned |
| `MaskedKeyDecodeFailed` / `AesGcmDecryptTagDoesNotMatch` | The masked secret is malformed or fails authentication (wrong scope / tampered) |
| `DefaultPskMustRotate` | The calling role's PSK is still the compiled-in default (dispatcher, pre-handler) |
| `DdiDecodeFailed` | Malformed request body |

## See also

- Derive the input secret: [`ecdh_derive.md`](./ecdh_derive.md)
- Wire schema: `fw/core/ddi/tbor/types/src/hkdf_derive.rs`
