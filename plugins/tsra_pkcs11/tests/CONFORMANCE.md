# Conformance summary

What the external tools show about the module, as of this tree. None of them
is a certification; each covers a slice, and every result is against the
simulator (`ddi_sock_server`) with the same module build that drives
hardware. `tests/HARDWARE.md` lists what only a device can show. The module's
deviations from PKCS#11 are in the README, under Deviations from PKCS#11 and
Using the token from applications.

"Per PR" means `.github/workflows/pkcs11.yml` on every pull request into main
that touches the module; "nightly" means `.github/workflows/pkcs11-nightly.yml`.
The interop checks run in the `ubuntu:26.04` container with the release's
packages, at the versions below when this summary was written; the gates run
on Ubuntu 24.04 and 26.04 alike.

## Conformance gates

**pkcs11-check** 0.2.3, pinned with every dependency by hash, as released
(`tests/pkcs11-check/`). Per PR, on both releases: the 496 listed tests in
the files on return codes, security probes, attributes, data objects,
buffers, digests, mechanism flags, multi-part calls and known answers.
Nightly: the whole fast profile, where the 1059 listed tests must pass and
nothing else may pass outside `baseline.txt`. Its README says what stays off
and why; the tests that take random data from the token, which has no
generator, are among them.

**OpenSC p11test** 0.27.1 (`tests/p11test/`), built alone against cmocka.
Per PR and nightly, in the container. The token holds one key of each kind:
EC P-256 that signs, EC P-384 that derives, RSA-2048 that signs and one that
decrypts (imported), AES-256. p11test's JSON report must equal `golden.json`.
7 tests run their cases and pass: the mechanism list, the interface list,
read-only (each key's signature and decryption mechanisms), multi-part
signatures, EC signatures over data of every length, usage, and PSS and
OAEP (the hash and MGF pairings the token takes and refuses, OAEP
decryption with the imported RSA key included).
`secret_tests` and `wrap_tests` pass but run no case, so `golden.json` pins
them empty: p11test 0.27.1 gives a secret key no mechanisms (its secret-key
search never sets the key's type, so its mechanism table skips AES), and it
knows no wrap or unwrap mechanism the token offers (the token's only one is
`CKM_RSA_AES_KEY_WRAP`, for unwrap). No setup change reaches either; AES
and the unwrap are covered by the functional suite.
`wait_test` skips (it needs an interactive card insertion), and
`derive_tests` fails by design: it reads the ECDH secret back, which never
leaves the device.

**pkcs11-provider's test suite**, release 1.2.0, the version of the Ubuntu
26.04 package (`tests/pkcs11-provider/`). Per PR and nightly, in the
container, the suite runs as released, with the distribution's provider in
front of the module and `setup.sh` in place of its own token setup. 9 of
its 30 tests must pass: `certs`, `democa`, `digest`, `ecc`, `oaepsha2` (on
an RSA key that decrypts), `pubkey`, `readkeys`, `rsapss` and `session`.
`offlist.md` gives the reason for each of the other 21: Ed25519, Ed448,
X25519, X448 and ML-DSA keys; RSA key generation and EC keys that sign and
derive (`basic` and `tls` end with them); ECDH; plaintext key import (AES,
HKDF, host keys); raw RSA and PKCS#1 v1.5; random numbers; kryoptic's PIN
lock; RSA keys with an allowed-mechanism list; tlsfuzzer; and a mandatory
`provider=pkcs11` query, which the SDK's session seed does not survive. The
TLS handshakes with token keys run in the nginx check below.

## Applications

The checks of `tests/interop/` run per PR and nightly, in the container;
pkcs11-tool and the import tool run on the runners, as their entries say. Each
is judged by its output and a proof that the token did the work:

- **OpenSSL 3.5.5 with pkcs11-provider 1.2.0**: `openssl dgst` with the four
  SHA digests on the token; the provider's debug log must show `C_DigestInit`.
- **nginx 1.28.3** through pkcs11-provider: TLS 1.3 with a token EC P-256
  key and an imported RSA-2048 key, a master with two workers, checked with
  curl. Both certificates are signed on the token; the provider's debug log
  must show a `C_SignInit` for each handshake.
- **GnuTLS 3.8.12**: `p11tool` lists the token and generates an EC key with
  its default template; `certtool` signs a certificate on the token;
  `gnutls-serv` serves TLS 1.3 with the key to `gnutls-cli`, and OpenSC's
  `pkcs11-spy` must log a `C_SignInit` for the handshake.
- **NSS 3.120**: `modutil` adds the module; `certutil -R` makes a request
  with an EC key generated to sign only, which OpenSSL verifies; NSS's default
  EC key (signs and derives), an RSA key and a `pk12util` import are refused.
- **p11-kit 0.26.2**: the module registered in a private configuration shows
  in `p11-kit list-modules`, and `p11tool` finds the token through it.
- **OpenSC pkcs11-tool** (the release's package): per PR, the information,
  slot and digest calls, AES and EC key generation, and the refusals of a
  dual-use EC key and of a plaintext import; nightly, three threads at once.
- **The import tool** (`tools/tsra_pkcs11_import.c`,
  `tests/import_tool_test.sh`): per PR, on both releases. RSA keys of every
  size that sign and decrypt, one with a 4-byte public exponent, and EC keys
  of every curve that sign, imported and used on the token, the results
  checked on the host; EC keys of every curve imported to derive, which the
  token lists with that usage alone; the ID the tool reports; wrong PIN, PIN
  lines too long or with a NUL byte, bad and encrypted PEM files, unsupported
  sizes, exponents, curves and key types, and usages a key cannot have are
  refused, and bad arguments are usage errors. The OAEP round trips of the
  decrypting keys run on 26.04 only: OpenSC before 0.26 (Ubuntu 24.04) passes
  no OAEP source, so the test skips them there and says so on its last line.
  p11test's `pss_oaep_test` also decrypts OAEP with an imported key, in the
  container.

## Reproducing a run

Each check is a script that takes the module and finds the simulator through
`TSRA_DDI_ARGS`, `TSRA_PKCS11_ID` and `TSRA_PKCS11_OBK_PATH`, as
`tests/start_sock_server.sh` sets them up in CI and `tests/run_validation.sh`
locally. The per-PR part of pkcs11-check and the import tool's test run in
`run_validation.sh`. p11test, pkcs11-provider's suite and the
interop checks need the container's packages:

```sh
cargo build -p tsra_pkcs11 && cargo build -p ddi_sock_server
(umask 077; head -c 48 /dev/urandom > target/owner-backup-key.bin)
target/debug/ddi_sock_server tcp://127.0.0.1:0 &   # prints its endpoint
docker run --rm --network host -v "$PWD:$PWD" -w "$PWD" \
    -e TSRA_DDI_ARGS="transport=sock;sock=<endpoint>" \
    -e TSRA_PKCS11_ID=01010101010101010101010101010101 \
    -e TSRA_PKCS11_OBK_PATH="$PWD/target/owner-backup-key.bin" \
    ubuntu:26.04 bash -c '
        apt-get update && apt-get install -y --no-install-recommends \
            ca-certificates curl build-essential openssl libssl-dev pkcs11-provider \
            nginx gnutls-bin libnss3-tools p11-kit opensc meson ninja-build \
            libcmocka-dev expect &&
        m=target/debug/tsra_pkcs11.so t=plugins/tsra_pkcs11/tests &&
        $t/pkcs11-provider/run.sh $m /tmp/pkcs11-provider &&
        $t/p11test/run.sh $m /tmp/p11test &&
        $t/interop/pkcs11_provider.sh $m && $t/interop/nginx.sh $m &&
        $t/interop/consumers.sh gnutls $m && $t/interop/consumers.sh nss $m &&
        $t/interop/consumers.sh p11-kit $m'
```

The owner backup key file holds 48 random bytes, mode 0600. The checks keep
their work and their stores in the container's `/tmp`, so the root-owned
files go with the container.
