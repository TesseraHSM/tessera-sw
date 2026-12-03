# pkcs11-provider tests left off

The tests of pkcs11-provider's suite (release 1.2.0) that `run.sh` does not
run, each with its reason. `run.sh` fails when a test of the suite is neither
here nor in `include-list.txt`. Upstream's own setup enables each test only
for the software tokens that have what it needs; the reasons below are this
token's.

- `aead`: imports its AES-GCM key in clear (`EVP_SKEY_import_raw_key`), and
  the token's GCM keys come only from generation or unwrap.
- `cms`: decrypts by ECDH with the EC key. An EC key signs or derives, never
  both, and the token keeps the ECDH secret on the device, so the provider
  cannot read the shared secret it needs.
- `ecdh`: the same ECDH as `cms`, read back as bytes.
- `ecxc`: X25519 and X448 keys, which the token does not have (the suite
  enables it only for softhsm and kryoptic).
- `edwards`: Ed25519 and Ed448 keys, which the token does not have.
- `fork`: generates an RSA key on the token; RSA keys arrive only by unwrap.
- `genkey`: runs no test on its own (`tgenkey` without arguments performs
  none); `basic` drives it, and `keygen.patch` cuts that part, because it
  generates RSA keys and EC keys that sign and derive.
- `hkdf`: derives from key bytes the provider imports in clear; the token's
  HKDF takes only an ECDH secret on the device.
- `imported`: imports host keys into the token in clear.
- `mldsa`: ML-DSA keys, which the token does not have.
- `pem_encoder`: generates RSA and EC keys on the token through the
  provider, with RSA keys and an EC key that signs and derives.
- `pinlock`: counts failed logins to a PIN lock, a feature of kryoptic (the
  suite enables it only there); the token has no PIN counter of its own.
- `pkey`: generates RSA keys on the token.
- `rand`: draws from the token's random generator; the token has none
  (`CKR_RANDOM_NO_RNG`).
- `rsa`: raw RSA signatures and PKCS#1 v1.5 on a caller's hash, through
  `CKM_RSA_X_509` and `CKM_RSA_PKCS`, which the token does not offer.
- `rsapssam`: RSA keys restricted by `CKA_ALLOWED_MECHANISMS`, which the
  suite generates; the import tool sets no such list.
- `skey`: imports AES keys in clear and runs modes the token lacks (ECB,
  CTR, OFB, CFB). AES-CBC through the provider also needs the SDK to stop
  holding back the last block of a stream (SDK issue #51).
- `tlsfuzzer`: needs tlsfuzzer and tlslite-ng, which the release tarball
  does not carry.
- `uri`: forces every operation onto the provider (`-propquery
  provider=pkcs11`). The SDK draws the seed of its device session from
  OpenSSL's global random generator, which that query leaves without a
  provider, so `C_Login` fails with `CKR_DEVICE_ERROR`.
