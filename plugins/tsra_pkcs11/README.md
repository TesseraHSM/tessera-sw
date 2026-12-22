# TSRA PKCS#11 module

A standalone **PKCS#11 (Cryptoki) v3.1** module for the TSRA. It links the
native C API (`tsra.h`, generated from `api/native`) the same way
`plugins/ossl_prov` does.

## Status: digests, AES, EC and RSA keys, ciphers, ECDSA, RSA signatures and OAEP, HMAC, key unwrap, key derivation, host objects

Unimplemented PKCS#11 entry points return `CKR_FUNCTION_NOT_SUPPORTED` (after
`C_Initialize`; before it every entry point other than `C_Initialize` and the
function-list / interface queries reports `CKR_CRYPTOKI_NOT_INITIALIZED`, as
the spec requires). Implemented so far:

- **Library / slots / sessions** — `C_Initialize`, `C_GetInfo`, slot/token/
  mechanism enumeration (real TSRA partitions become slots), sessions and the
  login state machine. The "PKCS 11" interface comes in versions 3.1 (the
  default), 3.0 and 2.40 (`C_GetInterfaceList`, `C_GetInterface`), and
  `C_GetFunctionList` returns the 2.40 table.
  `C_GetMechanismList` reports only the thirty-three mechanisms below, and
  `C_GetTokenInfo` the real session counts (at most 256 sessions).
  See Threads, processes and fork for the locking rules.
- **`C_Login`**: runs the TSRA provisioning ceremony and opens one device
  session for the token. On a provisioned partition it first checks the PIN
  with a device session; on a partition that is not provisioned (after
  power-on, or after a reset) it provisions it. Either way it then registers
  the SDK's recovery callbacks with that credential and the material in the
  resiliency directory (see Configuration), so the SDK can restore the
  partition after a reset, in this process and in the others logged in on the
  same directory (see Resets, migration and recovery). The steps run under the
  directory's lock, so concurrent first logins of several processes run one
  after the other. Login state is per token, so every PKCS#11 session of the
  slot shares that one device session. It closes at `C_Logout`, when the
  slot's last session closes, and at `C_Finalize`. The token has one user; see
  User role and PIN.
- **Host objects** — `C_CreateObject` / `C_DestroyObject` / `C_GetAttributeValue`
  / `C_SetAttributeValue` / `C_GetObjectSize` / `C_FindObjects*` against the
  host object store: in memory, or token objects in files with
  `TSRA_PKCS11_PERSIST` (see Configuration). Every template is checked
  against one attribute type table before anything is stored or matched: a
  `CK_BBOOL`, `CK_ULONG` or `CK_DATE` value of the wrong size or content is
  `CKR_ATTRIBUTE_VALUE_INVALID`, and no value is read at a wrong length. A
  template takes at most 64 attributes (`CKR_ARGUMENTS_BAD`, also for
  `C_GetAttributeValue`) and 1 MiB of values (`CKR_ATTRIBUTE_VALUE_INVALID`).
  The file store keeps a token object in a record of at most 256 KiB,
  attribute values, masked key body and, for a private object, its seal
  included; a larger one is `CKR_DEVICE_MEMORY`, as is a write that a full
  disk or quota refuses, or a file size limit while `SIGXFSZ` is ignored or
  blocked (by default the signal ends the process). Private token objects are
  sealed (see Private objects at rest) in one device AES-GCM call, which
  takes at most 16 KiB with the record header, so a private record is
  `CKR_DEVICE_MEMORY` beyond that. `C_CreateObject` needs `CKA_CLASS`
  (`CKR_TEMPLATE_INCOMPLETE`) naming a data object, a certificate or a key
  (any other class is `CKR_ATTRIBUTE_VALUE_INVALID`), creates no secret or
  private key (see Deviations), and refuses the attributes only the token
  sets (`CKA_LOCAL`, `CKA_ALWAYS_SENSITIVE`, `CKA_NEVER_EXTRACTABLE`,
  `CKA_KEY_GEN_MECHANISM`, `CKA_UNIQUE_ID`, and `CKA_TRUSTED` TRUE, which is
  the Security Officer's: `CKR_ATTRIBUTE_READ_ONLY`).
  A public key needs `CKA_KEY_TYPE`, an EC one also `CKA_EC_PARAMS` and
  `CKA_EC_POINT`, an RSA one `CKA_MODULUS` and `CKA_PUBLIC_EXPONENT`
  (`CKR_TEMPLATE_INCOMPLETE`), none of them empty
  (`CKR_ATTRIBUTE_VALUE_INVALID`). The curve must be P-256, P-384 or P-521
  (`CKR_CURVE_NOT_SUPPORTED`) and the point a DER OCTET STRING holding an
  uncompressed point of that curve's length (`CKR_ATTRIBUTE_VALUE_INVALID`);
  whether it lies on the curve is not checked.
  `CKA_VALUE` of a sensitive key answers `CKR_ATTRIBUTE_SENSITIVE`.
  `C_SetAttributeValue` changes only the attributes PKCS#11 marks modifiable
  for the object's class (label, ID, dates, usage flags), and applies a
  template all-or-nothing; on keys `CKA_SENSITIVE` can only become TRUE and
  `CKA_EXTRACTABLE` only FALSE, and the usage flags of an EC or RSA key
  (created public keys included; only `CKA_WRAP` and `CKA_UNWRAP` of the
  unwrapping key pair change) and of a derived generic secret or HMAC key
  stay as made (see Deviations).
  `C_DestroyObject` needs a read/write session
  for a token object (`CKR_SESSION_READ_ONLY`) and refuses an object with
  `CKA_DESTROYABLE` FALSE (`CKR_ACTION_PROHIBITED`).
  `C_GetObjectSize` reports the bytes of the attribute values plus the masked
  key body. `C_CopyObject` is not implemented.
  A session object is destroyed when the session that created it closes, a
  private one also at `C_Logout`; token objects outlive both (see Key storage
  and key lifetime).
- **`C_Digest*` (SHA-1/256/384/512)** — host-side digests (one-shot and
  multi-part); every other digest mechanism returns `CKR_MECHANISM_INVALID`.
- **`C_GenerateKey` (`CKM_AES_KEY_GEN`, `CKM_AES_XTS_KEY_GEN`)** — generates a
  key on the device and stores its **masked blob** (the TSRA key's only
  durable form) as the object's key body. The device has three disjoint AES key
  kinds, so the template picks one, and the key records it as
  `CKA_ALLOWED_MECHANISMS`:

  | Mechanism and template | Key | `CKA_KEY_TYPE` | `CKA_VALUE_LEN` |
  |---|---|---|---|
  | `CKM_AES_KEY_GEN` | AES for `CKM_AES_CBC` / `_CBC_PAD` | `CKK_AES` | 16, 24, 32 |
  | `CKM_AES_KEY_GEN` + `CKA_ALLOWED_MECHANISMS = { CKM_AES_GCM }` | AES-GCM | `CKK_AES` | 32 |
  | `CKM_AES_XTS_KEY_GEN` | AES-XTS | `CKK_AES_XTS` | 64 |

  PKCS#11 has no GCM key-generation mechanism, hence the allowed-mechanism
  list; a list mixing families (GCM with CBC) is refused. A caller's narrower
  list (`{ CKM_AES_CBC }`) is kept and enforced. Generated keys are always
  sensitive, unextractable and local — a template asking otherwise is rejected
  (note: OpenSC `pkcs11-tool --keygen` needs its `--sensitive` flag for this
  reason). A key is private (`CKA_PRIVATE` TRUE, visible only while logged
  in); only a session key may set `CKA_PRIVATE` FALSE, so `pkcs11-tool
  --keygen` also needs `--private` (see Deviations).
- **`C_Encrypt` / `C_Decrypt` one-shot (`CKM_AES_CBC`, `CKM_AES_CBC_PAD`,
  `CKM_AES_GCM`, `CKM_AES_XTS`)** — each `C_EncryptInit`/`C_DecryptInit`
  takes only a secret key, checks its class, type, usage and allowed
  mechanisms in the same store read that returns its masked blob, and unmasks
  the blob into a fresh device key that lives exactly as long as the
  operation; a key serves only its own family. Input and
  output may be the same buffer; the binding stages the input whenever the two
  ranges overlap, because the native API cannot hold a read and a write slice
  over the same bytes.
  - GCM takes `CK_GCM_PARAMS` with a 12-byte IV and a 128-bit tag only (the
    device supports no other sizes) and optional AAD. The tag is appended to
    the ciphertext. A failed tag check currently reports
    `CKR_FUNCTION_FAILED`: the SDK delivers it as a generic device-command
    failure that the module cannot tell apart from a device fault.
  - XTS takes the 16-byte tweak (little-endian sector number, below 2^64 - 1:
    see Deviations) and encrypts the whole message as one data unit, which
    the device caps at 8 KiB: a message must be a non-zero multiple of 16
    bytes up to 8192.

- **`C_Encrypt` / `C_Decrypt` with `CKM_RSA_PKCS_OAEP`**: one-shot, as
  PKCS#11 defines it (`C_EncryptUpdate` and the other multi-part calls return
  `CKR_FUNCTION_NOT_SUPPORTED`, or `CKR_OPERATION_ACTIVE` after a one-shot
  size query). The public key of an unwrapped decrypting key
  encrypts, its private key decrypts. `CK_RSA_PKCS_OAEP_PARAMS` names SHA-256,
  SHA-384 or SHA-512 with MGF1 of the same hash and `CKZ_DATA_SPECIFIED`; a
  label is honoured (see Deviations). A message is at most k - 2hLen - 2
  bytes (`CKR_DATA_LEN_RANGE`), a ciphertext exactly the modulus length k
  (`CKR_ENCRYPTED_DATA_LEN_RANGE`). A sizing call reports the modulus length to
  encrypt and the longest message to decrypt; a buffer too short for the
  decrypted message gets `CKR_BUFFER_TOO_SMALL` and its exact length. The
  device decrypts into a buffer of the module's own, and only a good result
  reaches the caller's buffer: every failed decryption (bad padding, wrong
  label, a ciphertext above the modulus) returns one
  `CKR_ENCRYPTED_DATA_INVALID` and leaves the buffer untouched, so the return
  code tells nothing about the padding (the time of the call does, see
  Deviations). `CKM_RSA_PKCS` is not offered (see Deviations).

- **Multi-part `C_EncryptUpdate` / `C_EncryptFinal` and `C_DecryptUpdate` /
  `C_DecryptFinal` (the four AES mechanisms)**: the one-shot lifetime rules
  apply, and one operation cannot mix one-shot and multi-part calls
  (`CKR_OPERATION_ACTIVE`). The result always equals the one-shot result.
  - CBC and CBC-PAD run through the SDK's stream context. It holds back the
    last full block until the final call, even without padding, so an
    update's output trails its input by up to one block (the spec allows
    that). A sizing probe on an update reports an upper bound, because the
    SDK's own sizing call would already consume the data.
  - GCM and XTS buffer the parts and run the one-shot operation at the final
    call. The device has no incremental GCM or XTS, the SDK's GCM decrypt
    needs the tag before the data, and a PKCS#11 XTS operation is one data
    unit. So their updates return no output, a GCM decrypt releases no
    plaintext before the tag is checked, and the one-shot size limits apply to
    the sum of the parts.
  - The OpenSSL provider works around the same SDK constraints
    (`plugins/ossl_prov/src/tsra_ossl_cipher.c`).

- **`C_GenerateKeyPair` (`CKM_EC_KEY_PAIR_GEN`)**: generates a P-256, P-384
  or P-521 key pair on the device, named by the public template's
  `CKA_EC_PARAMS` as a named-curve OID; any other curve returns
  `CKR_CURVE_NOT_SUPPORTED`; `C_GetMechanismInfo` says so with `CKF_EC_F_P`,
  `CKF_EC_OID` and `CKF_EC_UNCOMPRESS` on every EC mechanism. The private key
  signs or derives, never both (see Deviations). `CKA_EC_POINT` is the
  uncompressed point in a DER OCTET STRING. The private key is sensitive,
  unextractable and local, and private: only a session private key may set
  `CKA_PRIVATE` FALSE (see Deviations). The public key is not private unless
  the template says so, and is readable while logged out. Both objects keep
  the pair's masked blob as their key body: the SDK verifies only with a
  device key, and only unmasking the pair gives one. The module only ever
  verifies with the public key's copy. Deleting the private key does not
  revoke that copy; like every masked key, it unmasks for the partition's
  login until the partition's masking key changes.
- **`C_Sign*` / `C_Verify*` (`CKM_ECDSA`, `CKM_ECDSA_SHA1`, `_SHA256`,
  `_SHA384`, `_SHA512`)**: each init unmasks the pair into device keys that
  live as long as the operation, like the cipher operations. A signature is
  r || s, 64, 96 or 132 bytes. The hashing mechanisms work one-shot and
  multi-part (through the SDK's stream); `CKM_ECDSA` signs a hash the caller
  made, one-shot only (`C_SignUpdate` and `C_SignFinal` return
  `CKR_FUNCTION_NOT_SUPPORTED`), and takes 20, 32, 48 or 64 bytes (see
  Deviations). A signature of the wrong length returns
  `CKR_SIGNATURE_LEN_RANGE`, a wrong one `CKR_SIGNATURE_INVALID`. A key's
  `CKA_ALLOWED_MECHANISMS`, if it has one, is enforced.
- **`C_Sign*` / `C_Verify*` with RSA (`CKM_SHA1_RSA_PKCS`, `_SHA256_`,
  `_SHA384_`, `_SHA512_`, the same four with `_PSS`, and `CKM_RSA_PKCS_PSS`)**,
  on RSA keys of 2048, 3072 or 4096 bits from `C_UnwrapKey`: the private key
  signs, its companion public key verifies. A signature is one modulus long; a
  sizing call reports that length, a shorter buffer gets
  `CKR_BUFFER_TOO_SMALL` and keeps the operation, a longer one gets the exact
  length. The hashing mechanisms work one-shot and multi-part.
  PKCS#1 v1.5 takes no parameter; PSS takes `CK_RSA_PKCS_PSS_PARAMS` whose
  `hashAlg` is the mechanism's hash (any of SHA-1, SHA-256, SHA-384 and
  SHA-512 for `CKM_RSA_PKCS_PSS`), `mgf` MGF1 of that hash (see Deviations),
  and `sLen` at most emLen - hLen - 2; anything else returns
  `CKR_MECHANISM_PARAM_INVALID` at the init call, the salt check once the key
  is known. `CKM_RSA_PKCS_PSS` signs a hash the caller made, exactly one hash
  of `hashAlg` long (`CKR_DATA_LEN_RANGE`), in one call, as PKCS#11 defines
  it. A PSS signature verifies only with the salt length it was made with.
- **`C_GenerateKeyPair` (`CKM_RSA_PKCS_KEY_PAIR_GEN`)**: returns a public and
  a private object for the partition's RSA unwrapping key, the only RSA key
  the device has (see Deviations). The template must ask for exactly that
  key: `CKA_MODULUS_BITS` 2048 and `CKA_WRAP` TRUE in the public template,
  `CKA_UNWRAP` TRUE in the private one, no other usage TRUE, and, if given,
  the exponent 65537. Anything else that asks for another key returns
  `CKR_TEMPLATE_INCONSISTENT` (no `CKA_MODULUS_BITS`:
  `CKR_TEMPLATE_INCOMPLETE`). As in other templates, a value of the wrong size
  or `CKA_ALWAYS_AUTHENTICATE` TRUE returns `CKR_ATTRIBUTE_VALUE_INVALID` (see
  Deviations), an attribute only the token sets `CKR_ATTRIBUTE_READ_ONLY`, and
  an attribute array `CKR_ATTRIBUTE_TYPE_INVALID`. Both objects carry the
  modulus, the exponent, `CKA_ID` (the SHA-1 of the modulus) and
  `CKA_ALLOWED_MECHANISMS = { CKM_RSA_AES_KEY_WRAP }`; the private one is
  sensitive and unextractable, and private on the token (see Deviations).
- **`C_UnwrapKey` (`CKM_RSA_AES_KEY_WRAP`)**: the only way a key from outside
  enters the token. The blob is the RSA-OAEP encryption of an AES
  key-encryption key under the unwrapping key, then the target key wrapped
  under that key with RFC 5649. `CK_RSA_PKCS_OAEP_PARAMS` must name SHA-256,
  SHA-384 or SHA-512 with MGF1 of the same hash, `CKZ_DATA_SPECIFIED` and no
  label (the SDK passes none to the device); `ulAESKeyBits` is 128, 192 or
  256. The target is an AES, AES-GCM or AES-XTS key, picked by the template
  as at generation (`CKA_CLASS` and `CKA_KEY_TYPE` are required); its length
  comes from the blob, so `CKA_VALUE_LEN` may be left out. A blob of the
  wrong length returns `CKR_WRAPPED_KEY_LEN_RANGE`; every other bad blob
  (tampered, wrong key-encryption key, wrong OAEP hash) returns one
  `CKR_WRAPPED_KEY_INVALID`, so the error tells nothing about where the
  unwrap failed, and no object is created. The unwrapping key needs
  `CKA_UNWRAP` (`CKR_KEY_FUNCTION_NOT_PERMITTED`). An unwrapped key is
  sensitive and unextractable like a generated one, but not local
  (`CKA_LOCAL`, `CKA_ALWAYS_SENSITIVE` and `CKA_NEVER_EXTRACTABLE` FALSE,
  `CKA_KEY_GEN_MECHANISM` unavailable). An XTS key whose two halves are equal
  unwraps but is refused at use (`CKR_FUNCTION_FAILED`), as FIPS 140-3
  requires. The target can also be an RSA or EC private key
  (`CKA_CLASS` `CKO_PRIVATE_KEY`, `CKA_KEY_TYPE` `CKK_RSA` or `CKK_EC`, both
  required): a PKCS#8 key of 2048, 3072 or 4096 bits, or on P-256, P-384 or
  P-521 with its public point, whose size or curve comes from the blob's
  length (see Deviations). An RSA key signs or decrypts and an EC key signs or
  derives, exactly one (`CKR_TEMPLATE_INCONSISTENT`, with the rule in the debug
  trace). The template takes no key material and no public values
  (`CKR_TEMPLATE_INCONSISTENT`); a `CKA_EC_PARAMS` must name the blob's curve.
  The private key is sensitive, unextractable and not local, and private
  unless a session key's template says otherwise; its private components
  answer `CKR_ATTRIBUTE_SENSITIVE`. The
  unwrap also stores the key's public key, as a second object (see
  Deviations).
- **`C_WrapKey`** returns `CKR_FUNCTION_NOT_SUPPORTED`: no key ever leaves
  the device.
- **`C_DeriveKey` (`CKM_ECDH1_DERIVE`, `CKM_HKDF_DERIVE`)**: the two run in
  sequence. ECDH agrees between the token's EC private key and a peer's
  public point into a shared secret, a `CKK_GENERIC_SECRET` object as long
  as the curve's coordinate (32, 48 or 66 bytes) that only derives; HKDF
  derives from that secret an AES key of the CBC family (`CKA_VALUE_LEN` 16,
  24 or 32, required) or an HMAC key (`CKK_SHA256_HMAC`, `CKK_SHA384_HMAC`,
  `CKK_SHA512_HMAC`, as long as its hash). Both keys exist only masked, like
  every key here; the template needs `CKA_CLASS` and `CKA_KEY_TYPE`
  (`CKR_TEMPLATE_INCOMPLETE`), and the shapes the device fixes are listed
  under Deviations. The ECDH base key is an EC private key with `CKA_DERIVE`
  TRUE, the HKDF base key the ECDH secret: a key of another type or class
  (the EC public key among them) returns `CKR_KEY_TYPE_INCONSISTENT`, a key
  without `CKA_DERIVE` or one whose `CKA_ALLOWED_MECHANISMS` lacks the
  mechanism `CKR_KEY_FUNCTION_NOT_PERMITTED`. The base key's policy, curve
  and masked blob come from one read of its record. A derived key is sensitive,
  unextractable and not local, keeps the base key's `CKA_ALWAYS_SENSITIVE`
  and `CKA_NEVER_EXTRACTABLE`, is private unless a session key's template
  says otherwise, and records its one family in `CKA_ALLOWED_MECHANISMS`
  (`CKM_HKDF_DERIVE` for the secret, the HMAC mechanism of an HMAC key's
  hash). `C_CreateObject` still creates none of these keys (see Deviations).
  `CKM_SP800_108_COUNTER_KDF` is not offered.
- **`C_Sign*` / `C_Verify*` with HMAC (`CKM_SHA256_HMAC`, `CKM_SHA384_HMAC`,
  `CKM_SHA512_HMAC`)**, on the HMAC keys `C_DeriveKey` makes: one secret key
  signs (`CKA_SIGN`) and verifies (`CKA_VERIFY`), and only with the mechanism
  of its hash (see Deviations). One-shot and multi-part. A tag is as long as
  the hash, 32, 48 or 64 bytes; a sizing call reports that length, a shorter
  buffer gets `CKR_BUFFER_TOO_SMALL` and keeps the operation. A message is at
  most 1024 bytes, in one call or summed over the parts: more returns
  `CKR_DATA_LEN_RANGE` and ends the operation (see Deviations). A tag of
  another length returns `CKR_SIGNATURE_LEN_RANGE`, a wrong one
  `CKR_SIGNATURE_INVALID`. To verify, the device computes the tag and the
  module compares it with the caller's in constant time, then wipes it; the
  SDK's own HMAC verification compares in a time that depends on the tags.
  The `_GENERAL` mechanisms (truncated tags) and HMAC over SHA-1 or SHA-224
  are not offered.
- **Ending an operation**: `C_DigestInit`, `C_EncryptInit`,
  `C_DecryptInit`, `C_SignInit` and `C_VerifyInit` with a NULL mechanism end
  the session's active operation of their kind (and return `CKR_OK` when
  there is none), and `C_SessionCancel` ends the operations its flags name.

## Deviations from PKCS#11

- **One user, no PIN management.** There is no Security Officer, and
  `C_InitToken`, `C_InitPIN` and `C_SetPIN` are not supported. A wrong PIN
  returns `CKR_FUNCTION_FAILED`, not `CKR_PIN_INCORRECT`. See User role and
  PIN, and its Unsupported PIN operations for changing the PIN.
- **No random-number generator.** The device offers the host none, so the
  token does not set `CKF_RNG`, and `C_GenerateRandom` and `C_SeedRandom`
  return `CKR_RANDOM_NO_RNG`.
- **An AES-GCM key is a key kind of its own.** The device keeps CBC, GCM and
  XTS keys apart, so a key serves only its own family (table above). A GCM key
  is requested with `CKA_ALLOWED_MECHANISMS = { CKM_AES_GCM }` at generation;
  with OpenSC: `pkcs11-tool --keygen --key-type aes:32 --sensitive --private
  --allowed-mechanisms AES-GCM`. A key generated without that list is a CBC
  key, and `CKM_AES_GCM` on it returns `CKR_KEY_FUNCTION_NOT_PERMITTED`. In
  PKCS#11 an AES key without the attribute serves every AES mechanism.
- **GCM IV uniqueness is the caller's duty.** The caller supplies the 12-byte
  IV in `CK_GCM_PARAMS`, and neither the module nor the device checks that an
  IV is never reused with the same key. The message-based API, in which a
  token can generate the IVs, is not implemented.
- **No plaintext key import.** Keys enter the token only by generation, by
  unwrap and by derivation; the device holds them only masked.
  `C_CreateObject` with a secret, private or public key that carries key
  material (`CKA_VALUE`, `CKA_PRIVATE_EXPONENT`, `CKA_PRIME_1`, `CKA_PRIME_2`,
  `CKA_EXPONENT_1`, `CKA_EXPONENT_2`, `CKA_COEFFICIENT`) returns
  `CKR_TEMPLATE_INCONSISTENT`, and a secret or private key without it
  `CKR_TEMPLATE_INCOMPLETE`. Tools that import plaintext keys, such as OpenSC
  `pkcs11-tool --write-object --type secrkey` or `privkey`, get this error.
- **An EC private key signs or derives, not both.** The device makes a
  signing key or a deriving key. A private-key template with both `CKA_SIGN`
  and `CKA_DERIVE` TRUE, or neither, returns `CKR_TEMPLATE_INCONSISTENT`, and
  the debug trace (`TSRA_PKCS11_DEBUG=1`) names the rule. Ask for one:
  `pkcs11-tool --keypairgen --key-type EC:prime256v1 --usage-sign` (or
  `--usage-derive`). Tools that ask for both by default, such as
  `pkcs11-tool` without a `--usage-*` option, get this error. The usage
  stays as generated: `CKA_SIGN`, `CKA_VERIFY` and `CKA_DERIVE` of an EC key
  are read-only (`CKR_ATTRIBUTE_READ_ONLY`), where PKCS#11 lets them change,
  because the device key keeps the usage it was made with. The same holds
  for every usage flag of a derived generic secret or HMAC key.
- **No per-operation login.** The token has no context-specific login
  (`CKU_CONTEXT_SPECIFIC`) that would enforce `CKA_ALWAYS_AUTHENTICATE`, so a
  private-key or secret-key template with it TRUE returns
  `CKR_ATTRIBUTE_VALUE_INVALID`.
- **Token private and secret keys are always private.** The file store
  authenticates only private records, and a key's limits (`CKA_SIGN`,
  `CKA_ENCRYPT`, `CKA_ALLOWED_MECHANISMS`) are attributes in its record. So a
  token private-key or secret-key template with `CKA_PRIVATE` FALSE returns
  `CKR_TEMPLATE_INCONSISTENT`, and a clear record holding a private or secret
  key, which only an edit of the store can make, is refused like a tampered
  one. A session key may be public. Ask for a private token key:
  `pkcs11-tool --keygen --key-type aes:32 --sensitive --private`; without
  `--private` the tool asks for a public token key and gets this error.
  PKCS#11 lets any token object be public.
- **Raw ECDSA takes 20, 32, 48 or 64 bytes.** The SDK infers the hash from
  the input length, so `CKM_ECDSA` input of any other length (SHA-224's 28
  bytes among them) returns `CKR_DATA_LEN_RANGE`. The module neither pads nor
  truncates; the device truncates a hash longer than the curve order, as
  PKCS#11 describes.
- **Verification and encryption need a login and a key from the device.**
  The SDK verifies and encrypts only through a device key, so `C_VerifyInit`
  and `C_EncryptInit` need the login's device session
  (`CKR_USER_NOT_LOGGED_IN`) even with a public key, and an EC or RSA public
  key made with `C_CreateObject` can neither verify nor encrypt
  (`CKR_KEY_HANDLE_INVALID`, or `CKR_KEY_FUNCTION_NOT_PERMITTED` when it lacks
  the usage). Use the public key a key pair generation or a private-key unwrap
  made.
- **No attribute arrays.** `CKA_WRAP_TEMPLATE`, `CKA_UNWRAP_TEMPLATE` and
  `CKA_DERIVE_TEMPLATE` return `CKR_ATTRIBUTE_TYPE_INVALID` in every template.
- **The one RSA key pair is the partition's unwrapping key.** The device
  generates no general RSA keys. `C_GenerateKeyPair` with
  `CKM_RSA_PKCS_KEY_PAIR_GEN` returns the partition's one fixed RSA-2048
  unwrapping key: the same key on every call and for every application, so
  repeated calls make further objects for the same key (with the same
  `CKA_ID`), and destroying the objects does not destroy the device key. The
  objects hold no key body; `C_UnwrapKey` fetches the device key each time and
  refuses an object whose modulus is not the partition's
  (`CKR_UNWRAPPING_KEY_HANDLE_INVALID`). They only wrap and unwrap: an RSA
  sign, verify or OAEP init with them returns `CKR_KEY_FUNCTION_NOT_PERMITTED`,
  and their other usage flags are read-only.
- **An unwrap into a private key leaves two objects.** The SDK has no public
  key import, so without a public key from the device nothing on the token
  could verify with or encrypt to an unwrapped key. `C_UnwrapKey` into an RSA
  or EC private key therefore also stores its public key, with the same masked
  blob, as `C_GenerateKeyPair` does, and returns the private key's handle.
  The public key takes `CKA_ID`, `CKA_LABEL` and `CKA_TOKEN` from the template,
  is not private, and verifies, encrypts or derives to match the private key.
  Without a `CKA_ID` both get the SHA-1 of the modulus (RSA) or of the
  uncompressed EC point. Find the public key with `C_FindObjects` on
  `CKO_PUBLIC_KEY` and that `CKA_ID`. Destroying one object leaves the other.
  PKCS#11 returns one object, the private key.
- **An RSA private key signs or decrypts, not both.** The device keeps one use
  per RSA key. A private-key template for `C_UnwrapKey` with both `CKA_SIGN`
  and `CKA_DECRYPT` TRUE, or neither, or any other usage TRUE (`CKA_UNWRAP`,
  `CKA_SIGN_RECOVER`, `CKA_DERIVE`), returns `CKR_TEMPLATE_INCONSISTENT`, and
  the debug trace names the rule. Unwrap the key twice to use it both ways. The
  usage flags of every RSA key, a public key made with `C_CreateObject`
  included, are read-only (`CKR_ATTRIBUTE_READ_ONLY`), as for EC keys; only
  `CKA_WRAP` and `CKA_UNWRAP` of the unwrapping key pair can still be turned
  off, which the module enforces itself. PKCS#11 lets an RSA key do both and
  the flags change.
- **No `CKM_RSA_PKCS`.** The SDK removes the PKCS#1 v1.5 encryption padding
  on the host and cannot answer a bad padding like a good one, which makes a
  padding oracle, and it signs no DigestInfo the caller builds. So
  `CKM_RSA_PKCS` returns `CKR_MECHANISM_INVALID` for every operation. Use
  `CKM_RSA_PKCS_OAEP` to encrypt and the hashing `_RSA_PKCS` or PSS mechanisms
  to sign. A protocol that needs TLS 1.2 RSA key exchange or PKCS#1 v1.5
  decryption cannot use the token for it.
- **OAEP decryption is not constant-time.** The device decrypts, and the SDK
  removes the OAEP padding on the host. Its check returns at once when the
  first byte of the decrypted block is not zero and runs both mask passes
  otherwise. The module answers every failure the same way, but the time of a
  call still shows whether that byte was zero, which is what Manger's attack
  on OAEP needs. An application that decrypts ciphertexts from parties it does
  not trust, who can measure its response times, is exposed until the SDK
  decodes in constant time. A caller that may decrypt gains nothing from it.
  An HSM usually removes the padding inside the device, in constant time.
- **OAEP encryption with a label leaks the label.** The SDK copies a
  non-empty label for OpenSSL and never frees the copy, so every encryption
  with a label loses the label's length in memory for the life of the process.
  The module answers size queries without the SDK, so they lose nothing;
  neither does encryption without a label. The functional tests under ASan
  suppress this one leak (`tests/lsan.supp`).
- **PSS and OAEP run MGF1 of their own hash.** The SDK takes PSS's MGF as
  given and then uses MGF1 with the signature hash, and runs OAEP only with
  MGF1 of the OAEP hash, SHA-2 only. So a PSS `mgf` other than MGF1 of
  `hashAlg`, an OAEP `hashAlg` other than SHA-256, SHA-384 or SHA-512 (SHA-1
  among them), an OAEP `mgf` of another hash, or a source other than
  `CKZ_DATA_SPECIFIED` returns `CKR_MECHANISM_PARAM_INVALID`. PKCS#11 allows any
  pairing of hash and MGF.
- **A private key's size or curve comes from the blob's length.** The SDK
  needs the RSA size or the EC curve before the device unwraps, and the module
  never sees the key. Each size and curve has a PKCS#8 length of its own: an
  EC key exactly one (blobs of 408, 456 and 512 bytes for P-256, P-384 and
  P-521), an RSA key one within a window (840 to 1488 bytes for 2048 bits, up
  to 2064 for 3072 and up to 2648 for 4096). A blob of another length returns
  `CKR_WRAPPED_KEY_LEN_RANGE`, an RSA key with components far shorter than
  real keys have may be read as the size below and is refused by the device
  (`CKR_WRAPPED_KEY_INVALID`), and a template `CKA_EC_PARAMS` of another curve
  returns `CKR_TEMPLATE_INCONSISTENT` (one naming no supported curve returns
  what it does at key generation). PKCS#11 reads all of it from the key.
- **An XTS key is unwrapped from the SDK's container.** The device keeps the
  two halves of an XTS key as two keys, and the SDK unwraps them from a
  format of its own: a 16-byte header (the bytes `TSRA-XTS`, then version 1,
  the lengths of the two blobs and two zero bytes, each a little-endian
  16-bit value), then one `CKM_RSA_AES_KEY_WRAP` blob for each 32-byte half. A
  single blob of the 64-byte key returns `CKR_WRAPPED_KEY_LEN_RANGE`.
- **ECDH yields only the curve's whole shared secret.** The SDK runs ECDH
  without a key derivation function and keeps the result on the device as a
  secret as long as the curve's coordinate that only derives. So
  `CK_ECDH1_DERIVE_PARAMS` must name `CKD_NULL` with no shared data, and the
  public data must be an uncompressed point of the base key's curve, raw or
  as the DER OCTET STRING `CKA_EC_POINT` holds; anything else, a point off
  the curve included, returns `CKR_MECHANISM_PARAM_INVALID`. The device
  also refuses a peer point whose x-coordinate is 0, a point on the curve,
  with a generic failure (`CKR_FUNCTION_FAILED`). The template
  asks for `CKO_SECRET_KEY` and `CKK_GENERIC_SECRET` (another key type, or
  any usage but `CKA_DERIVE` set TRUE, returns `CKR_TEMPLATE_INCONSISTENT`)
  with `CKA_VALUE_LEN` absent or exactly 32, 48 or 66 bytes for P-256, P-384
  or P-521 (`CKR_ATTRIBUTE_VALUE_INVALID`). The secret never leaves the
  device, so a template that asks for it not sensitive or extractable returns
  `CKR_TEMPLATE_INCONSISTENT` too: OpenSC `pkcs11-tool --derive` asks for
  that and gets this error. Derive the key you need from the secret on the
  token with `CKM_HKDF_DERIVE` instead.
  PKCS#11 also offers KDFs over the secret and truncates it to any
  `CKA_VALUE_LEN` of any secret key type.
- **HKDF runs extract and expand together, over SHA-2.** The device runs the
  whole HKDF of RFC 5869 and nothing else, with the salt as bytes. So
  `CK_HKDF_PARAMS` needs `bExtract` and `bExpand` TRUE, a salt of type
  `CKF_HKDF_SALT_NULL` or `CKF_HKDF_SALT_DATA` (not `CKF_HKDF_SALT_KEY`), at
  most 256 bytes of salt and 256 bytes of info (the device command's limit),
  and `prfHashMechanism` `CKM_SHA256`, `CKM_SHA384` or `CKM_SHA512`; anything
  else, `CKM_SHA_1` included, returns `CKR_MECHANISM_PARAM_INVALID`. An empty
  salt is the same as none. The base key is the ECDH secret only, and the
  derived key an AES key of the CBC family or an HMAC key; an AES-GCM or
  AES-XTS key, or a `CKK_GENERIC_SECRET`, returns `CKR_TEMPLATE_INCONSISTENT`.
  PKCS#11 also allows extract or expand alone, a salt from a key, any digest
  as the PRF and any key type as the target.
- **HMAC keys have one key type per hash.** The device fixes the hash when it
  derives an HMAC key and makes it as long as the hash, so an HMAC key is a
  `CKK_SHA256_HMAC`, `CKK_SHA384_HMAC` or `CKK_SHA512_HMAC` with
  `CKA_VALUE_LEN` absent or 32, 48 or 64 (`CKR_ATTRIBUTE_VALUE_INVALID`),
  signs and verifies only (another usage TRUE returns
  `CKR_TEMPLATE_INCONSISTENT`), and comes only from `CKM_HKDF_DERIVE`. An HMAC
  mechanism runs only on the key type of its own hash: `CKM_SHA256_HMAC` on a
  `CKK_SHA384_HMAC` key, on the ECDH secret or on any key that is not HMAC
  returns `CKR_KEY_TYPE_INCONSISTENT`. `CKK_GENERIC_SECRET` is the ECDH secret
  alone. PKCS#11 HMAC mechanisms also take `CKK_GENERIC_SECRET` keys of any
  length.
- **An HMAC covers at most 1024 bytes.** The device command holds at most
  1024 bytes of message, so `C_Sign` or `C_Verify` with a longer message, or a
  `C_SignUpdate` or `C_VerifyUpdate` that takes the parts past 1024 bytes,
  returns `CKR_DATA_LEN_RANGE` and ends the operation. The token's HMAC suits
  short messages, such as a key confirmation or a challenge; it cannot
  authenticate TLS records or files. PKCS#11 sets no limit.
- **HKDF reads the ECDH secret in the device's byte order.** On API 1.x
  devices, the only ones the module supports, the firmware hands HKDF the
  shared secret as it stores it: the x-coordinate least significant byte
  first and, for P-521, zero-padded to 68 bytes. SP 800-56A and RFC 5869 take
  the x-coordinate big-endian, as long as the field. So a key the token
  derives does not match the key an outside peer derives from the same
  exchange with the same HKDF inputs, and a protocol that needs both sides
  to agree fails. Keys derived and used on the token are not affected. This
  lasts until the SDK feeds HKDF the standard secret.
- **XTS tweaks are 64-bit.** The tweak, read as a little-endian 128-bit
  integer, must be below 2^64 - 1: its upper 8 bytes zero and its lower 8 not
  all 0xFF, so the device can advance it past the data unit. Any other tweak
  returns `CKR_MECHANISM_PARAM_INVALID`, where PKCS#11 allows any 16 bytes.
- **Fork and application mutexes.** A forked child starts with the module
  uninitialised: every call but `C_Initialize`, `C_GetFunctionList`,
  `C_GetInterfaceList` and `C_GetInterface` returns
  `CKR_CRYPTOKI_NOT_INITIALIZED`, so the child calls `C_Initialize` and
  `C_Login` again, and its login opens a device session of its own. The
  parent's session and object handles are unusable in the child, and no
  interface sets `CKF_INTERFACE_FORK_SAFE`: the inherited device sessions
  share the parent's connection to the device, and releasing them in the
  child would end the parent's. Until its `C_Initialize` the child holds a
  copy of the parent's module state: the input buffered by multi-part
  operations, running digests and the attribute values of objects kept in
  memory. That call wipes and frees it; what the SDK holds for the inherited
  handles stays in the child's memory until it execs or exits. `fork()`
  waits while another thread is inside a module call. The first
  `C_Initialize` registers the fork handlers, so a fork while another thread
  is inside a call made before it can leave the child's `C_Initialize`
  waiting forever. The module locks with
  its own mutex only: `C_Initialize` with application mutex callbacks needs
  `CKF_OS_LOCKING_OK` and returns `CKR_CANT_LOCK` without it. PKCS#11 lets a
  fork-safe library keep inherited sessions usable, and a library lock with
  the application's mutexes.
- **The module needs its resiliency directory at `C_Initialize`.**
  Recovery after a reset is always on, so `C_Initialize` creates the
  resiliency directory and returns `CKR_GENERAL_ERROR` when it cannot create
  or use it, as for any other bad setting, also in an application that never
  logs in or keeps its objects in memory. Set `TSRA_PKCS11_RESILIENCY_DIR` or
  `resiliency_dir` to another directory when the default does not suit (see
  Resiliency directory); the default, `/var/lib/tsra/resiliency`, needs
  `/var/lib/tsra` to exist.
- **A recovery can delay a call.** A call that meets a reset of the
  partition, as a live migration causes, waits while the SDK restores it:
  well below a second on the simulator, and about 13 s (five retries with a
  backoff from 400 ms) when the restore keeps failing. A call whose restore
  failed for good returns `CKR_USER_NOT_LOGGED_IN` (-29) or
  `CKR_DEVICE_ERROR`, while `C_GetSessionInfo` still reports the login: retry
  the call later, and call `C_Logout` and `C_Login` when
  `CKR_USER_NOT_LOGGED_IN` persists. See Resets, migration and recovery.
  PKCS#11 has no device that restores itself, and returns
  `CKR_USER_NOT_LOGGED_IN` only when no user is logged in.

## Key storage and key lifetime

The TSRA device keeps no keys. When it generates or unwraps a key, it returns
the key encrypted under a masking key that never leaves the device: the masked
blob.
The masked blob is the key's only durable form. The module stores it as the
key body of the PKCS#11 object, in memory or, with `TSRA_PKCS11_PERSIST=1`, in
the file store.

For every operation the module sends the masked blob to the device, which
unmasks it into a temporary device key. The module deletes that device key
when the operation ends, whatever the outcome. No device key outlives an
operation.

Which masking key encrypts the masked blob is chosen when the key is
generated. The device offers two: the masking key of the current device
session, which is gone when that device session closes, and the masking key
of the partition, which lasts as long as the partition's provisioning. The
module always uses the partition masking key, for token and session objects
alike: it passes `TSRA_KEY_PROP_ID_SESSION` as false. The module opens one
device session per login and closes it at `C_Logout`, when the slot's last
PKCS#11 session closes, at `C_CloseAllSessions` and at `C_Finalize`. With the
device-session masking key every key would become unusable at each of those
points, whatever its PKCS#11 lifetime.

The partition's RSA unwrapping key is the exception: the device keeps it for
good, so its objects hold no masked blob, and `C_UnwrapKey` asks the device
for the key at every call.

PKCS#11 object lifetime is therefore managed by the module alone, as the
specification describes it:

| Object | Destroyed when |
|---|---|
| session object | the PKCS#11 session that created it closes (`C_CloseSession`, `C_CloseAllSessions`, `C_Finalize`) |
| private session object | also at `C_Logout`, whichever session of the slot calls it |
| token object | `C_DestroyObject`, and with the memory store `C_Finalize` |

What a token key survives:

- `C_Logout` and `C_Login`, the close of the slot's last session, and
  `C_CloseAllSessions`: yes. `C_Finalize` and `C_Initialize` in the same
  process: yes, with the file store.
- Another process on the same device: yes. On the simulator every process of
  one server run shares the device (`persist.a_second_process_reads_the_private_object`
  unmasks a record key of another process). Hardware checklist item H-d.
- A partition reset, as a live migration causes: yes. The next `C_Login` of
  any process, or the SDK inside a running call, provisions the partition
  again with the material in the resiliency directory, and the masked blobs
  unmask as before; see Resets, migration and recovery, also for the one
  order in which processes logged in before must log in again.
- A power cycle: expected yes, with the same owner backup key, endorsement
  key and stored backup masking key, which the first login after power-on
  provisions the partition with; hardware checklist item H-e. The simulator
  keeps nothing over a restart.

## Private objects at rest

The file store keeps public token objects in clear and seals every private
one (`CKA_PRIVATE` TRUE) with AES-GCM on the device:

- Every write of a private object, a change of its attributes included, has
  the device generate a new AES-256 GCM key, masked under the partition
  masking key like every other key. The device encrypts the object's
  attributes and key body with it, and the module deletes the device key.
  The record holds the masked key, the ciphertext and the 16-byte tag. Its
  header (format version, attribute count, key body length) stays in clear
  and is covered by the tag, as are the record's slot and object number,
  which are not stored: a record copied over another object, or into another
  slot, fails its tag. An older copy of the same record still opens; the
  store does not detect a rollback.
- Each key encrypts one record only, so the GCM nonce is fixed (all zero)
  and never repeats under a key. This needs no random generator, which the
  device does not offer the host, and no counter on disk. The cost is one
  device key generation per private write.
- Reading a private object needs the login, whose device session unmasks the
  record's key and decrypts the record. A record whose tag does not match, or
  a clear record that claims `CKA_PRIVATE` or holds a private or secret key,
  is refused: `CKR_FUNCTION_FAILED`. So is every search that meets it, with a
  debug line naming the file, until the record is removed: the device reports
  a tag mismatch and its own fault alike, so leaving the record out could hide
  an object.
- A record whose key the device does not unmask (the partition was
  provisioned with other material than the key was masked under, such as
  another endorsement key; on the simulator, a new server) is invisible
  (`CKR_OBJECT_HANDLE_INVALID`, left out of searches) until the device
  unmasks that key again, as for token keys. New private objects work
  meanwhile.
- The record format is version 2. A version-1 record, from an earlier build,
  is refused with a debug line; remove its slot directory. A public token
  secret key from an earlier build is refused like a tampered record; destroy
  it before updating, or remove its record file.

Public objects are not authenticated. An EC or RSA public key's record
holds the pair's masked blob, but the module only verifies and encrypts with
it, and the device key does only what the pair was made for. A sealed record's
header holds its key's masked blob in clear, but the AES ciphers take only a
secret key, so no clear record can lend them either blob.

## Resets, migration and recovery

A live migration of the VM, or a firmware recovery, is expected to reset the
partition: the device keeps the owner backup key it sealed at power-on, but
wipes the partition's provisioning, its credential and masking keys, and the
device sessions need renegotiating. The simulator's `tsra_part_reset` models
this, and the suite makes the reset with it, which is how migration is
exercised here; on hardware it is checklist item H-e.

The SDK restores the partition when a call meets the reset: it provisions
the partition again with the credential of the process's last successful
login and the material in the resiliency directory (see Configuration), and
reopens the device sessions. In every process logged in before the reset the
PKCS#11 sessions and the login, object handles, operations in progress (a
multi-part cipher or signature included), token and session keys and private
objects stay, and the next call works with the same keys, except in the one
order described below. A process that
logs in after the reset restores the partition in its `C_Login`, also when
the reset came while that login waited for the directory's lock. A new
process's first login after a reset sets the credential: see After a reset
under User role and PIN.

**The delay.** The SDK retries a device call that meets the reset, with a
backoff from 400 ms, and restores the partition in between; a call that
restores takes well below a second on the simulator. The call holds the
module lock meanwhile (see Threads, processes and fork).

**A restore that fails.** The SDK gives up after five retries, about 13 s
in all. The call then returns `CKR_USER_NOT_LOGGED_IN` when its device
session could not be renegotiated (-29), as a key operation does, and
`CKR_DEVICE_ERROR` for the other device failures a reset leaves. Either way
the session and the login stay. When the restore failed before it reached
the device (the resiliency directory unreadable, or `tsra_bmk` missing,
with or without `mobk.bin`), a later call restores the partition once the
material is back; when it provisioned the partition but could not store the new
backup masking key, only `C_Logout` and `C_Login` bring the process's keys
back. A key whose masked blob no longer unmasks, because the partition was
provisioned with other material, is `CKR_KEY_HANDLE_INVALID`. A device
session closed under the module (-42, which no reset causes and the SDK does
not retry) is `CKR_USER_NOT_LOGGED_IN` too: log in again.

**The order that needs a new login.** Processes logged in before the reset
keep their sessions when one of them restores the partition first. When a
process that was not logged in logs in first instead, it provisions the
partition again, and the SDK does not advance its restore epoch for that:
the other processes' next key operations fail after about 13 s with
`CKR_USER_NOT_LOGGED_IN`, and they log out and in again, which destroys
their private session objects. This holds until the SDK advances the epoch
itself.

**A first login beside a restore.** The first `C_Login` after
`C_Initialize` opens its first device session before the SDK's recovery is
registered, so the SDK does not retry that session open. When other
processes reopen their device sessions at the same moment, after a reset,
the device is expected to answer it with a nonce mismatch (-24), as the
simulator answers two session opens at once: the login then fails with
`CKR_DEVICE_ERROR`, and a second `C_Login` is expected to succeed.

**What the simulator cannot show.** A power cycle, since the simulator keeps
nothing over a restart, a firmware crash, and faults of the transport or of
the host's disk beyond a refused write. `tests/RECOVERY.md` lists the faults
the suite makes and those only hardware can show; checklist items H-e and
H-f say what to run on a device.

## Threads, processes and fork

**Threads.** One module mutex serialises every call that uses sessions,
objects or the device, so threads may share the module and its sessions. The
module starts no threads and accepts `CKF_LIBRARY_CANT_CREATE_OS_THREADS`; for
application mutex callbacks see the deviation Fork and application mutexes. A
call that waits out a recovery holds the mutex up to about 13 s (see Resets,
migration and recovery); every other call of the process waits for it, and so
does a `fork()`. PKCS#11 leaves `C_Finalize` while other threads are inside
calls undefined; the module looks up its state under the mutex, so a call that
waited for the mutex while `C_Finalize` held it returns
`CKR_CRYPTOKI_NOT_INITIALIZED`, or `CKR_SESSION_HANDLE_INVALID` for a session
the finalize closed. Slots are not hot-pluggable, and `C_WaitForSlotEvent`
never blocks: it returns `CKR_NO_EVENT` with `CKF_DONT_BLOCK` and
`CKR_FUNCTION_NOT_SUPPORTED` without it.

**Processes.** Processes on one host share the partition, the file store,
whose every operation takes the store directory's `flock`, and the resiliency
directory, whose `flock` serialises first logins and restores and whose
restore epoch tells the other processes to reopen their device sessions; see
Resets, migration and recovery for the one order in which they must log in
again. Each process logs in with a device session of its own, so the device's
session capacity bounds how many processes are logged in at once (checklist
item H-h). The kernel drops a killed process's locks, so it blocks no other
process's recovery (`tests/RECOVERY.md`, R-j). A process killed during its
first login after power-on, after the device took the owner backup key and
before `mobk.bin` was written, is expected to leave a partition whose logins
fail until a power cycle (checklist item H-c). The OpenSSL provider can share
the partition and the key files; see the warning under Resiliency directory
before it uses its own resiliency on the same partition.

**Fork.** The deviation Fork and application mutexes says what a forked child
inherits and what it calls before it uses the token.

## Layering

| Layer | Files | Responsibility |
|---|---|---|
| C ABI | `tsra_pkcs11_dispatch.c` | the 2.40, 3.0 and 3.1 function lists and the "PKCS 11" interfaces over them; `C_LoginUser` |
| Framework | `tsra_pkcs11_module.c`, `tsra_pkcs11_slot.c`, `tsra_pkcs11_session.c`, `tsra_pkcs11_mech.c` | init, slots, sessions, login, operation state machine; the mechanism table is a device-free unit of its own |
| Host crypto | `tsra_pkcs11_digest.c` | self-contained SHA-1/256/384/512 (PKCS#11 digests must work in public sessions; the SDK digest needs a login) |
| Object store | `tsra_pkcs11_objstore.h`, `tsra_pkcs11_objstore_mem.c` | host-side objects behind a vtable seam; the in-memory backend |
| File store | `tsra_pkcs11_objstore_file.c`, `tsra_pkcs11_store_record.c`, `tsra_pkcs11_store_io.c` | the persistent backend for token objects (session objects stay in memory): one record file per object, private ones sealed through the device, the record codec, and the crash-safe, owner-only filesystem primitives with a cross-process lock |
| Object policy | `tsra_pkcs11_attr_types.c`, `tsra_pkcs11_attr_policy.c` | the attribute type table and template ceilings every template entry point uses; what `C_CreateObject` may create and which attributes `C_SetAttributeValue` may change, per class; device-free units of their own |
| Key operations | `tsra_pkcs11_crypt.c`, `tsra_pkcs11_sign.c`, `tsra_pkcs11_template.c`, `tsra_pkcs11_ec_template.c`, `tsra_pkcs11_rsa_params.c` | key-backed entry points: operation state and the masked-blob store/unmask flow (CK_RV only); the keygen template validation, key-family choice, cipher and sign mechanism policy, the EC templates and encodings, and the PSS and OAEP parameters are device-free units of their own |
| Key import | `tsra_pkcs11_unwrap.c`, `tsra_pkcs11_unwrap_params.c`, `tsra_pkcs11_unwrap_private.c` | `C_UnwrapKey` and the unwrapping key pair behind `C_GenerateKeyPair`; the mechanism parameters, the unwrap and key pair templates and the public key decoding, and for private keys the blob length windows and the templates of both objects, are device-free units of their own |
| Key derivation | `tsra_pkcs11_derive.c`, `tsra_pkcs11_derive_params.c` | `C_DeriveKey` with ECDH and HKDF; the mechanism parameters, the ECDH peer key, the base key policy and the derived-key templates are a device-free unit of their own |
| Configuration | `tsra_pkcs11_config.c` | the configuration file and environment, the PIN rules and the owner backup key file; a device-free unit of its own |
| HSM binding | `tsra_pkcs11_hsm.c`, `tsra_pkcs11_key.c`, `tsra_pkcs11_status.c`, `tsra_pkcs11_resiliency.c` | the only code that calls `tsra_*` and maps `tsra_status` to `CK_RV`; the SDK's recovery callbacks over the resiliency directory, a device-free unit of their own |
| Not implemented | `tsra_pkcs11_stubs.c` (generated) | everything else → `CKR_FUNCTION_NOT_SUPPORTED` |

The object store is the emulation layer PKCS#11 requires and the device does not
provide (no persistent, attribute-templated, searchable key store). It is fronted
by the `tsra_pkcs11_objstore` vtable, so the in-memory and the file backend
serve the same callers.

## Build

```sh
# Against the simulator over the DDI socket transport (no physical device):
cargo build -p tsra_pkcs11
# -> target/debug/tsra_pkcs11.so and the import tool target/debug/tsra_pkcs11_import
# Start a simulator and point the module at it before loading it: the script
# exports TSRA_DDI_ARGS, provisioning inputs for this simulator and its own
# recovery directory, never shared with another device:
eval "$(plugins/tsra_pkcs11/tests/start_sock_server.sh target)"
```

`build.rs` drives CMake, which imports `tsra_api_native` via Corrosion and
generates `tsra.h` with cbindgen.

The same module and SDK build supports hardware and the simulator. Neither
transport supplies built-in provisioning inputs.

`include/pkcs11-v3.1/` holds the OASIS PKCS #11 v3.1 headers, vendored
unmodified under their own copyright; see the `NOTICE` file there. The
copyright check skips those three files by name.

## Configuration

The module reads its settings at `C_Initialize` and again at every
`C_Login`: from the file `TSRA_PKCS11_CONF` names, if set, and from the
environment, which wins over the file key by key. The file has one
`key = value` per line; a line starting with `#` is a comment.
`tsra_pkcs11.conf.sample` next to this README shows every key.

| Key | Environment | Default | Meaning |
|---|---|---|---|
| `persist` | `TSRA_PKCS11_PERSIST` | `0` | `1` keeps token objects in files under `store_dir`; `0` keeps them in memory until the process ends. |
| `store_dir` | `TSRA_PKCS11_STORE_DIR` | `/var/lib/tsra/pkcs11` | The file store, one subdirectory per slot. |
| `obk_path` | `TSRA_PKCS11_OBK_PATH` | none | The 48-byte owner backup key file. Every `C_Login` reads it; only a login that provisions the partition hands it to the device. The OpenSSL provider's `tsra-obk-path` file fits. |
| `resiliency_dir` | `TSRA_PKCS11_RESILIENCY_DIR` | `/var/lib/tsra/resiliency` | The partition's recovery material, which `C_Login` and the SDK use to restore it after a reset; slot N > 0 uses `slot-<N>` inside it. The OpenSSL provider's default resiliency directory. `C_Initialize` creates it and fails with `CKR_GENERAL_ERROR` when it cannot create or use it, also in an application that never logs in or keeps its objects in memory. `C_Login` keeps the directory `C_Initialize` checked; a new setting takes effect at the next `C_Initialize`. |
| `debug` | `TSRA_PKCS11_DEBUG` | `0` | `1` traces to stderr. |

Credentials are never read from the file, only from the environment, as 32
hex characters (16 bytes) each:

- `TSRA_PKCS11_ID`: the partition ID.
- `TSRA_PKCS11_PIN`: a default PIN, as the 16-byte credential PIN (a typed
  PIN zero-padded). With it the token reports
  `CKF_PROTECTED_AUTHENTICATION_PATH`, and a `C_Login` without a PIN uses it.

The module has no built-in partition ID or owner backup key. Hardware and simulator
connections both need explicit configuration in every process: without `TSRA_PKCS11_ID`
or `obk_path`, `C_Initialize` returns `CKR_GENERAL_ERROR` with a debug line.
`C_Initialize` only takes the key file's name; the key is in memory only
during a `C_Login`. Every `C_Login` reads the file before it opens the device session,
also on a provisioned partition, and returns `CKR_FUNCTION_FAILED` with a
debug line when it is missing, a symbolic link or not exactly 48 bytes.

A bad setting fails closed instead of falling back to a default: an unknown
key (a credential included), a line without `=`, a boolean other than `1`,
`0`, `true` or `false` (any case), a credential that is not 32 hex
characters, a missing or empty file, and a path that is not absolute,
contains `..` or is longer than 4095 bytes make `C_Initialize` return
`CKR_GENERAL_ERROR`. `TSRA_PKCS11_DEBUG=1` prints the reason, with the line
for the file. Every path, `TSRA_PKCS11_CONF` included, must be absolute and
may carry a `file:` prefix; the module drops a trailing `/` or `/.` from
the paths it is given, so a link in the last component is refused however
it is spelt. The configuration file and the owner backup key file must be
regular files, not symbolic links.

The module creates a missing store directory with mode 0700 (its parent must
exist) and refuses an existing one that is not a directory the calling user
owns with mode 0700, so `C_Initialize` fails.

### Resiliency directory

Recovery after a reset is always on. `C_Initialize`
creates the resiliency directory the same way as the store directory and
returns `CKR_GENERAL_ERROR` when it is unusable (a symbolic link, another
owner, a mode other than 0700, no parent), and also when it is the store
directory or lies inside it. The store keeps every slot N in
`<store_dir>/slot-<N>`, the resiliency directory keeps slot 0 in itself and
slot N > 0 in `slot-<N>`, and each of these directories has a `.lock`: a
resiliency directory inside the store could be one of the store's slot
directories and share its `.lock`, which deadlocks the module. Each
partition needs a directory of its own: two devices on one would mix their
backup masking keys and endorsement keys. The directory holds:

- `tsra_bmk`, `tsra_epoch`, `tsra_muk`: the SDK's backup masking key, restore
  epoch and masked unwrapping key, one raw file each, which the SDK writes
  through the module, named and laid out as in the OpenSSL provider's
  resiliency storage. The SDK's own restore advances the epoch, so the
  other processes logged in on the directory reopen their device sessions;
  a login that provisions the partition does not (see Resets, migration and
  recovery).
- `mobk.bin`: the masked owner backup key, which the first `C_Login` after
  power-on stores.
- `pota_private_key.der` (an ECPrivateKey DER) and `pota_public_key.der` (its
  SubjectPublicKeyInfo DER): the P-384 endorsement key, which the first
  provisioning creates and every later one uses. The device derives the
  partition's masking key from it, so it must never change for a partition.
- `.lock`, which every process `flock`s while it provisions or restores (the
  provider's resiliency storage uses the same name).

The module writes each file, here and in the store directory, to a temp file
`.<name>.<random>.tmp` beside it and renames that over the file. A crash in
between can leave the temp file behind, owner-only (0600) like the file and
holding the bytes the file was to receive. Nothing removes it; delete it
when no process uses the directory.

`C_Login` returns `CKR_FUNCTION_FAILED` with a debug line when the
partition is provisioned or reset but `mobk.bin` is missing, so it could not
be restored; when `mobk.bin` is there but `tsra_bmk` is not; when only one
endorsement key file is there, or the two are not one P-384 key pair; and
when a file cannot be read or written. The SDK stores `tsra_bmk` during the
first provisioning, before the module stores `mobk.bin`, so a missing one
beside it was lost: read as none, it would let the device make a new
masking key, and no stored key would unmask again. A restore after a reset
fails the same way (see Resets, migration and recovery). The one
exception is a public endorsement key file alone while `mobk.bin` is missing
too, which only a first login that died between the two files leaves: the
next login on a partition that is not provisioned removes it and creates a
new pair. A login refused for a missing `mobk.bin` after a reset removes the
endorsement key pair it made, so the directory stays as it was. A wrong or
damaged `mobk.bin` of the right length, or another endorsement key than the
one that provisioned the partition, makes the SDK drop the stored backup
masking key at the next restore, and every stored key with it: keep the
directory as it is, back it up with the owner backup key, and restore the
whole directory, never single files.

**Upgrading.** A partition provisioned before this directory existed (by an
earlier build of the module, or by the OpenSSL provider with its own paths)
has no `mobk.bin` in it, so `C_Login` refuses it until the partition is
provisioned again after a power cycle (on the simulator: a new server).

**Sharing with the OpenSSL provider.** The provider can provision and use
the same partition with the same material: give it the same owner backup key
file, and point its `tsra-mobk-path`, `tsra-pota-private-key-path` and
`tsra-pota-public-key-path` at `mobk.bin`, `pota_private_key.der` and
`pota_public_key.der` here (for slot N > 0, the ones in `slot-<N>`: the
provider has no slot subdirectories). The module uses the base names of the
provider's defaults, but the provider reads these files from the paths it is
given, by default in its working directory, not from this directory. These
files are all the two share. The module provisions the partition: with its
resiliency off, the provider stores no `tsra_bmk`, so on a partition it
provisioned, with its `mobk.bin` here, `C_Login` fails as above. The provider would use the SDK's files and
`.lock` here only with its own resiliency enabled on this directory (the
directory is its default), which the warning below rules out.

> **Warning:** do not enable the OpenSSL provider's resiliency
> (`TSRA_RESILIENCY_ENABLED`) on a partition the module uses. The provider's
> callback for the masked owner backup key returns the raw owner backup key
> file, which makes the SDK clear `tsra_bmk` and `tsra_muk` at the next
> restore in that process: every key stored by the module or the provider is
> lost. This holds until the provider returns the masked key.

## User role and PIN

This is the agreed user-role and PIN behaviour. The module logs in with the
device's V1 session, whose credential is a 16-byte partition ID plus a
16-byte PIN, so the token has exactly one user.

It opens the partition at device API revision 1.0, as the OpenSSL provider
and engine do. A device that serves only revision 2.x takes no V1 session:
its slot is listed, but `C_GetTokenInfo`, `C_OpenSession`,
`C_GetMechanismList` and `C_GetMechanismInfo` return
`CKR_TOKEN_NOT_RECOGNIZED`, and the debug trace (`TSRA_PKCS11_DEBUG=1`)
names the revisions the device serves.

- `C_Login` as `CKU_USER` is the only login; `C_LoginUser` is the same call
  and ignores the username. `CKU_SO` returns `CKR_USER_TYPE_INVALID`: the
  device session has no Security Officer.
- A PIN has 4 to 16 bytes. It becomes the credential PIN zero-padded to 16
  bytes, unhashed, so the OpenSSL provider can present the same credential
  as raw bytes to the same partition. A PIN of another length returns `CKR_PIN_LEN_RANGE`, a PIN with
  a NUL byte `CKR_PIN_INVALID`. An empty PIN returns `CKR_PIN_LEN_RANGE`
  unless a default PIN is configured.
- A wrong PIN returns `CKR_FUNCTION_FAILED`, because the SDK reports a
  rejected credential as a generic failure (SDK issue #53). It becomes
  `CKR_PIN_INCORRECT` when the SDK names that status.
- The token reports `CKF_TOKEN_INITIALIZED` and `CKF_USER_PIN_INITIALIZED`
  from the start: there is no initialisation step, the first login does it.

**Trust boundary.** The first `C_Login` after power-on provisions the
partition with the configured partition ID, that login's PIN and the owner
backup key. Every later login, from any process, must present the same
credential until the next power cycle. So whoever opens the device node
first after power-on chooses the credential: restrict the device node to the
service account that runs the applications using this module.

**After a reset.** A reset clears the partition's credential too. A process
that was logged in restores the partition with the PIN of its last
successful login (a refused PIN is never kept for that), and its sessions
work on. But when a new `C_Login` comes first, it provisions the partition
again with the PIN it presents, and with the material in the resiliency
directory the old keys come back under that PIN. So whoever can read the
resiliency directory and open the device node takes over the token's keys
with the first login after a reset, with any PIN, and a mistyped PIN there
locks out the real one: protect the resiliency directory like the owner
backup key, readable by the service account only.

### Unsupported PIN operations

`C_InitToken`, `C_InitPIN` and `C_SetPIN` return
`CKR_FUNCTION_NOT_SUPPORTED`. The device's V1 session, which the module
opens at API revision 1.0, has no PIN change, and the SDK changes a
credential only on a V2 session. The module reads no retry counter from the
device, so `C_GetTokenInfo` never sets `CKF_USER_PIN_COUNT_LOW`,
`CKF_USER_PIN_FINAL_TRY`, `CKF_USER_PIN_LOCKED` or
`CKF_USER_PIN_TO_BE_CHANGED`.

The PIN is fixed when the partition is provisioned, by the first `C_Login`
after power-on; what a reset does to it is under After a reset. To change
the PIN, stop every application that uses the token, power-cycle the device
and log in first with the new PIN. With the same owner backup key and
resiliency directory, the token's keys are expected to come back under the
new PIN (checklist items H-e and H-f); every application then logs in with
it. This is the first-login rule that Trust boundary and After a reset
describe as a risk.

## Using the token from applications

Applications find the token by its label, `TSRA partition 0` for the first
partition (`pkcs11:token=TSRA%20partition%200`). Every key operation needs
the login, and token objects outlive the process only with the file store
(`TSRA_PKCS11_PERSIST=1`, see Configuration). The checks in
`tests/interop/`, `tests/pkcs11-provider/` and `tests/p11test/` run the
setups below; `tests/CONFORMANCE.md` lists what each tool does and does not
do with the token.

**Keys.** An EC key pair is generated on the token with a private-key
template that signs or derives, not both (see Deviations):
`pkcs11-tool --keypairgen --key-type EC:prime256v1 --usage-sign`. GnuTLS
`p11tool --generate-privkey ECDSA` asks for a signing key by default; NSS
`certutil -R -k ec` needs `--keyOpFlagsOn sign --keyOpFlagsOff derive`, and
its default key, like pkcs11-provider's, is refused. RSA keys, and EC keys
made elsewhere, reach the token only by unwrap, through the import tool
below. RSA key generation (`pkcs11-tool --keypairgen --key-type rsa:2048`,
`certutil -R -k rsa`) and plaintext import (`pkcs11-tool --write-object
--type privkey`, `pk12util -i`) are refused.

**The import tool.** `cargo build -p tsra_pkcs11` also builds
`tsra_pkcs11_import` next to the module (`tools/tsra_pkcs11_import.c`). It
reads an unencrypted PEM private key, RSA of 2048, 3072 or 4096 bits with two
primes and a public exponent of at most four bytes or EC on P-256, P-384 or
P-521, wraps it for the partition's unwrapping key with
`CKM_RSA_AES_KEY_WRAP` and calls `C_UnwrapKey`, which stores the private key
and its public key as token objects. An EC key goes with its named curve and
its uncompressed public point, whatever form the PEM holds:

```sh
printf '%s\n' "$PIN" | TSRA_PKCS11_PERSIST=1 tsra_pkcs11_import \
    --module /path/to/tsra_pkcs11.so --key web.pem --usage sign --label web --id 02
```

The key pair outlives the tool only in the file store (see Configuration);
with the default memory store it is gone when the tool exits. The PIN is the
first line of standard input, a pipe or a file but not a terminal, never an
argument; a line longer than 256 bytes or with a NUL byte is refused.
`--usage` is `sign` or `decrypt` for an RSA key and `sign` or `derive` for an
EC key: a key does one of them (see Deviations), so a key that must do both
is imported twice. Without `--id` both objects get the SHA-1 of the modulus
or of the uncompressed EC point; the tool prints the ID either way. `--slot`
names a slot other than the first. The key is in clear only in the tool's
memory. The tool wipes the copies it holds (the PKCS#8 key, the key-encryption
key, the PIN) and reads the PEM file and the PIN unbuffered; OpenSSL's PEM
decoder and encoder free working copies without wiping them. The PEM file
stays the caller's to protect or delete. The tool exits 0 once the key is
on the token, 1 when the import fails and 2 for a usage error.

**Certificates** are plain objects:
`pkcs11-tool --login --write-object web.der --type cert --label web --id 02`.

**nginx through pkcs11-provider.** OpenSSL 3 reaches the token through
pkcs11-provider; checked with the Ubuntu 26.04 packages of OpenSSL 3.5.5,
pkcs11-provider 1.2.0 and nginx 1.28.3. nginx 1.28 reads a key only from a
file, so the key is named by a PEM file that holds its URI, which the
provider writes when `pkcs11-module-encode-provider-uri-to-pem` is set:

```ini
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect
[default_sect]
activate = 1
[pkcs11_sect]
module = /usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so
pkcs11-module-path = /path/to/tsra_pkcs11.so
pkcs11-module-token-pin = file:/path/to/pin
pkcs11-module-encode-provider-uri-to-pem = true
activate = 1
```

```sh
openssl req -new -x509 -key "pkcs11:object=web;type=private" -subj /CN=example.org \
    -out web.crt
openssl pkey -in "pkcs11:object=web;type=private" -out web.key
```

```nginx
env OPENSSL_CONF;
env TSRA_PKCS11_CONF;
env TSRA_PKCS11_DEBUG;
env TSRA_PKCS11_ID;
env TSRA_PKCS11_OBK_PATH;
env TSRA_PKCS11_PERSIST;
env TSRA_PKCS11_PIN;
env TSRA_PKCS11_RESILIENCY_DIR;
env TSRA_PKCS11_STORE_DIR;
env TSRA_DDI_ARGS;  # the simulator only
http {
    server {
        listen 443 ssl;
        ssl_certificate     web.crt;
        ssl_certificate_key web.key;
    }
}
```

nginx clears its workers' environment, and pkcs11-provider initialises the
module again in each worker, so pass every `TSRA_*` variable the service
sets with an `env` line, as above. The workers must be able to read the
store and the owner backup key: run them as the user that owns both. The
certificate signature and every TLS handshake are made on the token. TLS 1.3
signs RSA with PSS; TLS 1.2 RSA key exchange needs `CKM_RSA_PKCS`, which the
token does not offer.

**What pkcs11-provider cannot do with this token:**

- AES. The provider brings symmetric keys in clear, which the token refuses,
  and AES-CBC streams need the SDK to stop holding back the last block (SDK
  issue #51). AES-GCM through the provider needs the PKCS#11 message API,
  which the module does not implement.
- ECDH (`openssl pkeyutl -derive`, CMS with EC keys): the shared secret never
  leaves the device.
- RSA key generation, raw RSA and PKCS#1 v1.5 encryption.
- Random numbers: the token has no generator.
- A mandatory `provider=pkcs11` query on OpenSSL's default context
  (`default_properties = provider=pkcs11`, `-propquery provider=pkcs11`). The
  SDK draws the seed of its device session from OpenSSL's global random
  generator, which that query leaves without a provider, so `C_Login` returns
  `CKR_DEVICE_ERROR`. The optional `?provider=pkcs11` works.

**Other limits.** An HMAC covers at most 1024 bytes (see Deviations), so the
token's HMAC cannot authenticate TLS records. An AES-GCM key is generated
with `CKA_ALLOWED_MECHANISMS = { CKM_AES_GCM }` (see Deviations).

**GnuTLS, NSS and p11-kit.** GnuTLS tools take the module with `--provider`,
or from p11-kit, which loads a module file holding
`module: /path/to/tsra_pkcs11.so` (system-wide in `/etc/pkcs11/modules/`, for
one user in `~/.config/pkcs11/modules/`, which p11-kit ignores for root). NSS adds the module to a database
with `modutil -add tsra -libfile /path/to/tsra_pkcs11.so`.

## Testing

Each layer checks what the one below it cannot. The unit harnesses hold the
complete verdict matrices of the device-free logic. The functional suite
drives the real Cryptoki ABI with one representative case per verdict and
checks results with the host's OpenSSL, itself checked against published
vectors. The third-party suites check conformance as their authors wrote
them, the interop checks put the applications this README names in front
of the token, and `tests/HARDWARE.md` lists what only a device can show.
Every check that loads the module runs on the simulator (`ddi_sock_server`)
with the same module build that drives hardware.

`.github/workflows/pkcs11.yml` runs every check that fits the budget of a
pull request, on Ubuntu 24.04 and 26.04, and in an `ubuntu:26.04` container
the checks that need that release's packages. Every night
`.github/workflows/pkcs11-nightly.yml` runs that workflow again from main
and adds the checks that do not fit the budget. In the table, PR means per
pull request on both releases, and again nightly; container means in the
container job, per pull request and nightly (the job is called `interop`,
whatever the layer of its checks); local means in `tests/run_validation.sh`.

| Check | Layer | What it shows | Files | Runs | Details |
|---|---|---|---|---|---|
| Unit harnesses | unit | Every verdict of the device-free logic (templates, attributes, mechanisms, parameters, the object stores and their records, the configuration, the recovery callbacks) and the digest known answers, under UBSan and ASan | `tests/*_test.c`, `tests/build_units.sh` | PR, local | each harness's header |
| Template fuzzer | unit | The template and parameter decoders survive any input, 60 s of libFuzzer under ASan and UBSan | `tests/template_fuzz.c` | PR | its header |
| Functional suite | functional | 479 cases over the ABI: return codes and their order, every mechanism against the host oracle and NIST and Wycheproof vectors, object policy, sessions, login, fork and threads, key survival, resets and recovery | `integration-tests/cpp/` | PR: memory and file store, and an ASan module with the cases labelled `slow`; nightly: ASan and UBSan on both stores; local: memory and file store | `integration-tests/cpp/CMakeLists.txt`, each file's `@file` header |
| Recovery catalogue | recovery | The faults the suite makes, the module's answer to each and what only hardware shows; every case it names exists | `tests/RECOVERY.md`, `tests/recovery_report.sh` | PR, local: `--check`; nightly: one run's report, as an artifact | `tests/RECOVERY.md` |
| Line coverage | measure | Line coverage of `src/*.c` under the nightly functional runs, in the job summary and as an artifact | `tests/coverage_report.sh` | nightly | its header |
| pkcs11-check | conformance | 496 listed tests per pull request; nightly the whole fast profile, where the 1059 listed tests pass and every other pass is in the baseline | `tests/pkcs11-check/` | PR, local: `--pr`; nightly: `--full` | its README, `tests/CONFORMANCE.md` |
| pkcs11-provider's suite | conformance | 9 of the suite's 30 tests pass with the distribution's provider in front of the module, among them digests computed on the token | `tests/pkcs11-provider/` | container | `offlist.md` there, `tests/CONFORMANCE.md` |
| OpenSC p11test | conformance | p11test's report on one key of each kind equals a reviewed golden file | `tests/p11test/` | container | `tests/CONFORMANCE.md` |
| nginx | interop | TLS 1.3 through pkcs11-provider with a token EC key and an imported RSA key, each handshake signed on the token | `tests/interop/nginx.sh` | container | `tests/CONFORMANCE.md` |
| GnuTLS, NSS, p11-kit | interop | Keys, certificates and a TLS 1.3 handshake with GnuTLS; the keys NSS asks for and its refused imports; the module registered through p11-kit | `tests/interop/consumers.sh` | container | `tests/CONFORMANCE.md` |
| Import tool | interop | Host keys of every kind imported and used on the token, checked on the host, and the tool's refusals | `tests/import_tool_test.sh` | PR, local | `tests/CONFORMANCE.md` |
| pkcs11-tool | interop | The pkcs11-tool commands this README gives behave as Deviations from PKCS#11 says | `tests/pkcs11_tool.sh` | PR, local | its header |
| Hardware | hardware | What only a device can show, with the result expected | `tests/HARDWARE.md` | by hand | `tests/HARDWARE.md` |

`tests/run_validation.sh` runs the local checks in one go; it builds the
module, starts a simulator and needs OpenSC `pkcs11-tool` on `PATH`. A single
check needs a simulator first: `tests/start_sock_server.sh` starts one and
prints the variables that point the module at it, with the server's PID in
`TSRA_SOCK_SERVER_PID`.

```sh
cargo build -p tsra_pkcs11
eval "$(plugins/tsra_pkcs11/tests/start_sock_server.sh target)"
plugins/tsra_pkcs11/tests/pkcs11_tool.sh target/debug/tsra_pkcs11.so
```

The container checks run as `tests/CONFORMANCE.md` shows under Reproducing a
run. Every check that loads the module stops unless
`TSRA_PKCS11_RESILIENCY_DIR` names the recovery directory of the device under
test. `TSRA_PKCS11_MODULE` points the
functional suite at a module, and `TSRA_PKCS11_TEST_PIN` overrides the test
PIN 1234.
