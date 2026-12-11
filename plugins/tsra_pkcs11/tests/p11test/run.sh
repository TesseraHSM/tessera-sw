#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# Golden-result gate: OpenSC's p11test against the module. p11test tests
# the keys it finds on a token and never makes any, so the script first puts
# one key of each kind the token has on it: an EC P-256 key that signs and an
# EC P-384 key that derives (generated), an RSA-2048 key that signs and one
# that decrypts (imported with the module's import tool), and an AES-256 key
# (generated). p11test's JSON report must equal golden.json byte for byte, so
# every result, a refusal included, is pinned; a changed result fails until
# golden.json is regenerated with --update and the change reviewed.
#
#   run.sh [--update] <module.so> [work-dir]
#
# p11test is built alone from the pinned OpenSC release (its sources, a
# three-line config.h, libcrypto, cmocka); no OpenSC build is needed. work-dir
# (default: $RUNNER_TEMP or $TMPDIR or /tmp, plus tsra-p11test) keeps the
# downloaded tarball. The module takes its device settings from the
# environment (TSRA_DDI_ARGS, TSRA_PKCS11_ID, TSRA_PKCS11_OBK_PATH); the
# script gives it a fresh file store. Needs gcc, libssl-dev, libcmocka-dev,
# OpenSC pkcs11-tool and openssl. TSRA_PKCS11_TEST_PIN overrides the
# simulator PIN 1234; TSRA_PKCS11_IMPORT the import tool, by default the one
# the CMake build puts next to the module.
set -euo pipefail
# The log can hold the PIN and the work dir an RSA key: owner-only files.
umask 077

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UPDATE=0
if [ "${1:-}" = --update ]; then
    UPDATE=1
    shift
fi
MOD="${1:?usage: $0 [--update] <module.so> [work-dir]}"
WORK="${2:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/tsra-p11test}"
PIN="${TSRA_PKCS11_TEST_PIN:-1234}"
# OpenSC 0.27.1, tag commit 19868984dc4dc697af6a86d65ab32a1f19a43ea4.
VERSION=0.27.1
TARBALL="opensc-$VERSION.tar.gz"
URL="https://github.com/OpenSC/OpenSC/releases/download/$VERSION/$TARBALL"
SHA256=976f4a23eaf3397a1a2c3a7aac80bf971a8c3d829c9a79f06145bfaeeae5eca7

fail()
{
    echo "p11test gate: $*" >&2
    exit 1
}

[ -f "$MOD" ] || fail "module not found: $MOD"
MOD="$(cd "$(dirname "$MOD")" && pwd)/$(basename "$MOD")"
IMPORT="${TSRA_PKCS11_IMPORT:-$(dirname "$MOD")/tsra_pkcs11_import}"
[ -x "$IMPORT" ] || fail "no import tool at $IMPORT (cargo build -p tsra_pkcs11 builds it)"
mkdir -p "$WORK"
# The default lies in a shared temporary directory: use the work directory
# only if it is ours and not a link, then keep it to ourselves.
{ [ ! -L "$WORK" ] && [ -O "$WORK" ]; } || fail "$WORK is a link or another user's directory"
chmod 700 "$WORK"
WORK="$(cd "$WORK" && pwd)"

echo "== p11test from OpenSC $VERSION =="
if ! echo "$SHA256  $WORK/$TARBALL" | sha256sum -c --status > /dev/null 2>&1; then
    curl -fsSL --retry 3 -o "$WORK/$TARBALL" "$URL" || fail "cannot download $URL"
    echo "$SHA256  $WORK/$TARBALL" | sha256sum -c --status ||
        fail "$TARBALL does not match its pinned SHA-256"
fi
SRC="$WORK/opensc-$VERSION"
rm -rf "$SRC" "$WORK/store" "$WORK/report.json" "$WORK/p11test.log"
tar -xzf "$WORK/$TARBALL" -C "$WORK" "opensc-$VERSION/src" || fail "cannot unpack $TARBALL"
# What configure would put in config.h for p11test: OpenSSL on, and the version.
printf '#define ENABLE_OPENSSL 1\n#define VERSION "%s"\n#define PACKAGE_VERSION "%s"\n' \
    "$VERSION" "$VERSION" > "$SRC/config.h"
# p11test names the PIN in its login failure message, and the gate prints the
# log when it fails: the message loses the PIN.
HELPERS="$SRC/src/tests/p11test/p11test_helpers.c"
sed -i "s/ with user PIN '%s'\\\\n\", token\\.pin);/\\\\n\");/" "$HELPERS"
! grep -q "user PIN '%s'" "$HELPERS" || fail "cannot drop the PIN from p11test's login message"
gcc -O1 -w -I"$SRC" -I"$SRC/src" "$SRC"/src/tests/p11test/*.c -o "$WORK/p11test" \
    -lcrypto -lcmocka -ldl || fail "cannot build p11test"

echo "== one key of each kind =="
export TSRA_PKCS11_PERSIST=1
export TSRA_PKCS11_STORE_DIR="$WORK/store" # not pre-created: the module creates it
p11()
{
    pkcs11-tool --module "$MOD" --login --pin "$PIN" "$@" > /dev/null
}
p11 --keypairgen --key-type EC:prime256v1 --usage-sign --label ec-sign --id 01 ||
    fail "cannot generate the EC signing key"
p11 --keypairgen --key-type EC:secp384r1 --usage-derive --label ec-derive --id 02 ||
    fail "cannot generate the EC deriving key"
for usage in sign decrypt; do
    id="$([ "$usage" = sign ] && echo 03 || echo 04)"
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$WORK/rsa.pem" 2> /dev/null ||
        fail "cannot generate the RSA key that can $usage"
    printf '%s\n' "$PIN" | "$IMPORT" --module "$MOD" --key "$WORK/rsa.pem" \
        --usage "$usage" --label "rsa-$usage" --id "$id" > /dev/null ||
        fail "cannot import the RSA key that can $usage"
    rm -f "$WORK/rsa.pem"
done
p11 --keygen --key-type aes:32 --sensitive --private --label aes --id 05 ||
    fail "cannot generate the AES key"

echo "== p11test =="
# p11test exits with the number of its failed tests (cmocka's count), which
# the report pins. Any other status, a crash while the module unloads after
# the report is written included, fails the gate.
status=0
"$WORK/p11test" -m "$MOD" -s 0 -p "$PIN" -o "$WORK/report.json" > "$WORK/p11test.log" 2>&1 || status=$?
[ -s "$WORK/report.json" ] || { cat "$WORK/p11test.log"; fail "p11test wrote no report"; }
grep -E '^\[ +(OK|FAILED|SKIPPED) +\] [a-z_]+$' "$WORK/p11test.log" || true
failed="$(grep -c '"result": "fail"' "$WORK/report.json" || true)"
[ "$status" -eq "$failed" ] ||
    { cat "$WORK/p11test.log"; fail "p11test exited with $status, its report has $failed failed tests"; }
if [ "$UPDATE" -eq 1 ]; then
    cp "$WORK/report.json" "$HERE/golden.json"
    echo "p11test gate: golden.json updated; review the change before committing it"
    exit 0
fi
if ! diff -u "$HERE/golden.json" "$WORK/report.json"; then
    cat "$WORK/p11test.log"
    fail "the report differs from golden.json (above)"
fi
echo "p11test gate: the report equals golden.json"
