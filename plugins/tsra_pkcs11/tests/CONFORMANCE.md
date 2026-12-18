# Conformance summary

What the external tools show about the module, as of this tree. None of them
is a certification; each covers a slice, and every result is against the
simulator (`ddi_sock_server`) with the same module build that drives
hardware. `tests/HARDWARE.md` lists what only a device can show. The module's
deviations from PKCS#11 are in the README, under Deviations from PKCS#11 and
Using the token from applications.

Where and when each check runs is in the README, under Testing. pkcs11-check,
pkcs11-tool and the import tool run on Ubuntu 24.04 and 26.04; p11test,
pkcs11-provider's suite and the other applications run in the
`ubuntu:26.04` container with the release's packages, at the versions below
when this summary was written.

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
The token holds one key of each kind:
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
26.04 package (`tests/pkcs11-provider/`). The suite runs as released, with
OpenSSL 3.5.5 and the distribution's provider in front of the module and
`setup.sh` in place of its own token setup. 9 of its 30 tests must pass:
`certs`, `democa`, `digest`, `ecc`, `oaepsha2` (on an RSA key that
decrypts), `pubkey`, `readkeys`, `rsapss` and `session`. `digest` takes the
SHA digests from the provider by name and compares them with OpenSSL's, and
fails when the provider's digests are blocked, so the token computed them.
`offlist.md` gives the reason for each of the other 21: Ed25519, Ed448,
X25519, X448 and ML-DSA keys; RSA key generation and EC keys that sign and
derive (`basic` and `tls` end with them); ECDH; plaintext key import (AES,
HKDF, host keys); raw RSA and PKCS#1 v1.5; random numbers; kryoptic's PIN
lock; RSA keys with an allowed-mechanism list; tlsfuzzer; and a mandatory
`provider=pkcs11` query, which the SDK's session seed does not survive. The
TLS handshakes with token keys run in the nginx check below.

## Applications

The checks run in the container, except pkcs11-tool and the import tool,
which run on both releases. Each is judged by its output and a proof that
the token did the work:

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
- **OpenSC pkcs11-tool** (the release's package, `tests/pkcs11_tool.sh`): the
  README's commands. An AES key with `--sensitive --private` and an EC key
  pair with `--usage-sign` are generated; an EC key pair without a usage and
  a plaintext key written with `--write-object` are refused.
- **The import tool** (`tools/tsra_pkcs11_import.c`,
  `tests/import_tool_test.sh`): RSA keys of every size that sign and decrypt,
  one with a 4-byte public exponent, and EC keys of every curve that sign,
  imported and used on the token, the results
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
`TSRA_DDI_ARGS`, `TSRA_PKCS11_ID`, `TSRA_PKCS11_OBK_PATH` and
`TSRA_PKCS11_RESILIENCY_DIR`, which `tests/start_sock_server.sh` sets for a
simulator of its own. `tests/run_validation.sh` runs the checks that need no
container. The others need the packages of Ubuntu 26.04: start the
simulator on the host and run them in a container that mounts the checkout
at the same path. The module takes a recovery directory only from its
owner, so the container runs as the user who started the simulator, from an
image with the packages the CI container job installs, except nodejs, which
only its actions need. The container loads the module built on the host,
so build it on a release whose glibc is no newer than Ubuntu 26.04's:

```sh
docker build -t tsra-pkcs11-checks - <<'EOF'
FROM ubuntu:26.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl git build-essential cmake pkg-config perl \
    openssl libssl-dev libbsd-dev pkcs11-provider nginx gnutls-bin \
    libnss3-tools p11-kit opensc meson ninja-build libcmocka-dev expect
EOF
cargo build -p tsra_pkcs11
eval "$(plugins/tsra_pkcs11/tests/start_sock_server.sh target)"
docker run --rm --network host --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$PWD:$PWD" -w "$PWD" -e TSRA_DDI_ARGS -e TSRA_PKCS11_ID \
    -e TSRA_PKCS11_OBK_PATH -e TSRA_PKCS11_RESILIENCY_DIR tsra-pkcs11-checks bash -c '
        m=target/debug/tsra_pkcs11.so t=plugins/tsra_pkcs11/tests &&
        $t/pkcs11-provider/run.sh $m && $t/p11test/run.sh $m &&
        $t/interop/nginx.sh $m && $t/interop/consumers.sh gnutls $m &&
        $t/interop/consumers.sh nss $m && $t/interop/consumers.sh p11-kit $m'
kill "$TSRA_SOCK_SERVER_PID"
```

The checks keep their work and their stores in the container's `/tmp`, so
they go with the container.
