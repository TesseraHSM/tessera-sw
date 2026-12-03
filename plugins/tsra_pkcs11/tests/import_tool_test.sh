#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# Tests the key import tool (tools/tsra_pkcs11_import.c) against the module
# and the simulator. Round trips: host keys of each kind are imported, used
# on the token through OpenSC pkcs11-tool and checked on the host (an RSA and
# an EC signature verified with the host's public key, an OAEP message the
# host encrypted decrypted by the token, an EC key that derives listed with
# that usage alone); the tool reports the ID it was given, a 300-byte one
# included, or the one the module chose; --blob writes a blob of the length
# the module expects of the key. Refusals (exit 1, the reason printed, no
# object left): a wrong PIN, a PIN line too long or with a NUL byte, a file
# without a key, an encrypted key, RSA-1024, P-224, Ed25519 and a usage that
# does not suit the key. Usage errors (exit 2): a missing usage, --blob with
# a usage, an ID that is not hex and a slot that is not a number.
#
#   import_tool_test.sh <module.so>
#
# TSRA_PKCS11_IMPORT names the tool; by default it is the one the CMake build
# puts next to the module. The module takes its device settings from the
# environment; the script gives it a fresh file store. The partition must be
# provisioned with the test PIN already (a wrong PIN on a fresh partition
# would provision it). TSRA_PKCS11_TEST_PIN overrides the simulator PIN 1234.
# The last line counts the checks and the ones skipped: OpenSC before 0.26
# passes no OAEP source, so its pkcs11-tool cannot run the OAEP round trip.
set -euo pipefail

MOD="${1:?usage: $0 <module.so>}"
TOOL="${TSRA_PKCS11_IMPORT:-$(dirname "$MOD")/tsra_pkcs11_import}"
PIN="${TSRA_PKCS11_TEST_PIN:-1234}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
[ -f "$MOD" ] || { echo "import_tool_test: module not found: $MOD" >&2; exit 1; }
[ -x "$TOOL" ] || { echo "import_tool_test: no import tool at $TOOL" >&2; exit 1; }
export TSRA_PKCS11_PERSIST=1
export TSRA_PKCS11_STORE_DIR="$WORK/store" # not pre-created: the module creates it
export OPENSSL_CONF=/dev/null              # the host's own keys and checks
CHECKS=0
FAILS=0
SKIPS=0

# check <message> <command...>: run the command quietly; print the message
# with its verdict.
check()
{
    local msg="$1"
    shift
    CHECKS=$((CHECKS + 1))
    if "$@" > /dev/null 2>&1; then
        echo "  ok   : $msg"
    else
        echo "  FAIL : $msg"
        FAILS=$((FAILS + 1))
    fi
}

# run_tool <pin-file> <key> <tool options...>: the tool with that standard
# input; its output in $WORK/out, its exit status in $STATUS.
run_tool()
{
    local pin_file="$1"
    shift
    STATUS=0
    "$TOOL" --module "$MOD" --key "$@" < "$pin_file" > "$WORK/out" 2>&1 || STATUS=$?
}

# import <pin> <key> <tool options...>: run_tool with the PIN as one line.
import()
{
    printf '%s\n' "$1" > "$WORK/pin"
    shift
    run_tool "$WORK/pin" "$@"
}

# objects <label>: how many token objects have that label. A listing that
# fails stops the test, so a refusal cannot pass by an empty listing.
objects()
{
    pkcs11-tool --module "$MOD" --login --pin "$PIN" --list-objects > "$WORK/list" 2>&1 ||
        { cat "$WORK/list"; echo "import_tool_test: cannot list the token's objects" >&2; exit 1; }
    grep -c "label: *$1\$" "$WORK/list" || true
}

p11()
{
    pkcs11-tool --module "$MOD" --login --pin "$PIN" "$@"
}

host_key()
{
    openssl genpkey -algorithm "$1" "${@:3}" -out "$WORK/$2.pem" 2> /dev/null ||
        { echo "import_tool_test: cannot generate the host key $2" >&2; exit 1; }
}

echo "== round trips =="
printf 'signed on the token' > "$WORK/msg"
host_key RSA rsa2048 -pkeyopt rsa_keygen_bits:2048
import "$PIN" "$WORK/rsa2048.pem" --usage sign --label imp-rsa --id 0a01
check "an RSA-2048 key imports to sign" test "$STATUS" -eq 0
check "the tool reports the given ID" grep -q 'with ID 0a01$' "$WORK/out"
n="$(objects imp-rsa)"
check "the import leaves a private and a public key" test "$n" -eq 2
check "the RSA key signs SHA256-RSA-PKCS on the token" \
    p11 --sign --mechanism SHA256-RSA-PKCS --id 0a01 -i "$WORK/msg" -o "$WORK/rsa.sig"
openssl pkey -in "$WORK/rsa2048.pem" -pubout -out "$WORK/rsa2048.pub"
check "the RSA signature verifies with the host's public key" \
    openssl dgst -sha256 -verify "$WORK/rsa2048.pub" -signature "$WORK/rsa.sig" "$WORK/msg"

host_key EC p384 -pkeyopt ec_paramgen_curve:P-384
import "$PIN" "$WORK/p384.pem" --usage sign --label imp-ec --id 0a02
check "a P-384 key imports to sign" test "$STATUS" -eq 0
check "the EC key signs ECDSA-SHA384 on the token" \
    p11 --sign --mechanism ECDSA-SHA384 --signature-format openssl --id 0a02 \
    -i "$WORK/msg" -o "$WORK/ec.sig"
openssl pkey -in "$WORK/p384.pem" -pubout -out "$WORK/p384.pub"
check "the EC signature verifies with the host's public key" \
    openssl dgst -sha384 -verify "$WORK/p384.pub" -signature "$WORK/ec.sig" "$WORK/msg"

host_key RSA rsa3072 -pkeyopt rsa_keygen_bits:3072
import "$PIN" "$WORK/rsa3072.pem" --usage decrypt --label imp-oaep --id 0a03
check "an RSA-3072 key imports to decrypt" test "$STATUS" -eq 0
openssl pkeyutl -encrypt -inkey "$WORK/rsa3072.pem" -pkeyopt rsa_padding_mode:oaep \
    -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256 -in "$WORK/msg" -out "$WORK/msg.enc"
p11 --decrypt --mechanism RSA-PKCS-OAEP --hash-algorithm SHA256 --mgf MGF1-SHA256 \
    --id 0a03 -i "$WORK/msg.enc" -o "$WORK/msg.dec" > "$WORK/oaep" 2>&1 || true
if grep -q 'source_type=0' "$WORK/oaep"; then
    # OpenSC before 0.26 passes no OAEP source; PKCS#11 and the token need
    # CKZ_DATA_SPECIFIED.
    echo "  skip : the OAEP round trip (this pkcs11-tool sets no OAEP source)"
    SKIPS=$((SKIPS + 1))
else
    check "the RSA key decrypts the host's OAEP message on the token" \
        cmp -s "$WORK/msg" "$WORK/msg.dec"
fi

host_key EC p521 -pkeyopt ec_paramgen_curve:P-521
import "$PIN" "$WORK/p521.pem" --usage derive --label imp-derive --id 0a04
check "a P-521 key imports to derive" test "$STATUS" -eq 0
p11 --list-objects --type privkey --id 0a04 > "$WORK/derive" 2> /dev/null || true
check "the EC key derives and does nothing else" grep -q 'Usage: *derive$' "$WORK/derive"

host_key EC p256 -pkeyopt ec_paramgen_curve:P-256
import "$PIN" "$WORK/p256.pem" --usage sign --label imp-noid
check "a key imports without an ID" test "$STATUS" -eq 0
check "the tool reports the ID the module chose (a SHA-1)" \
    grep -q -E 'with ID [0-9a-f]{40}$' "$WORK/out"
long_id="$(printf 'ab%.0s' $(seq 300))"
import "$PIN" "$WORK/p256.pem" --usage sign --label imp-long-id --id "$long_id"
check "a key imports with a 300-byte ID" test "$STATUS" -eq 0
check "the tool reports the 300-byte ID" grep -q "with ID $long_id\$" "$WORK/out"
n="$(objects imp-long-id)"
check "the 300-byte ID import leaves a private and a public key" test "$n" -eq 2
import "$PIN" "$WORK/p256.pem" --blob "$WORK/p256.blob"
check "--blob writes the wrapped key" test "$STATUS" -eq 0
check "the P-256 blob has the length the module expects of a P-256 key (408 bytes)" \
    test "$(stat -c %s "$WORK/p256.blob")" -eq 408

echo "== refusals =="
# refused <what> <reason pattern> <label>: the run just made failed as an
# import (exit 1), said why, and left no object with that label.
refused()
{
    check "$1 is refused (exit 1)" test "$STATUS" -eq 1
    check "$1: the tool says why" grep -q -E -e "$2" "$WORK/out"
    n="$(objects "$3")"
    check "$1: no object is left" test "$n" -eq 0
}
import 9999 "$WORK/p256.pem" --usage sign --label bad-pin
refused "a wrong PIN" 'C_Login failed' bad-pin
head -c 257 /dev/zero | tr '\0' 1 > "$WORK/long-pin"
run_tool "$WORK/long-pin" "$WORK/p256.pem" --usage sign --label bad-long-pin
refused "a PIN line of 257 bytes" 'longer than 256 bytes or holds a NUL byte' bad-long-pin
printf '12\00034\n' > "$WORK/nul-pin"
run_tool "$WORK/nul-pin" "$WORK/p256.pem" --usage sign --label bad-nul-pin
refused "a PIN with a NUL byte" 'longer than 256 bytes or holds a NUL byte' bad-nul-pin
printf 'no key here\n' > "$WORK/junk.pem"
import "$PIN" "$WORK/junk.pem" --usage sign --label bad-pem
refused "a file without a key" 'holds no PEM private key' bad-pem
openssl pkey -in "$WORK/p256.pem" -aes256 -passout pass:secret -out "$WORK/enc.pem"
import "$PIN" "$WORK/enc.pem" --usage sign --label bad-enc
refused "an encrypted key" 'holds no PEM private key' bad-enc
host_key RSA rsa1024 -pkeyopt rsa_keygen_bits:1024
import "$PIN" "$WORK/rsa1024.pem" --usage sign --label bad-1024
refused "an RSA-1024 key" 'RSA key of 1024 bits is not supported' bad-1024
host_key EC p224 -pkeyopt ec_paramgen_curve:P-224
import "$PIN" "$WORK/p224.pem" --usage sign --label bad-224
refused "a P-224 key" 'curve secp224r1 is not supported' bad-224
host_key ED25519 ed25519
import "$PIN" "$WORK/ed25519.pem" --usage sign --label bad-ed
refused "an Ed25519 key" 'type ED25519 is not supported' bad-ed
import "$PIN" "$WORK/p256.pem" --usage decrypt --label bad-use-ec
refused "an EC key that decrypts" 'usage decrypt does not suit an EC key' bad-use-ec
import "$PIN" "$WORK/rsa2048.pem" --usage derive --label bad-use-rsa
refused "an RSA key that derives" 'usage derive does not suit an RSA key' bad-use-rsa

echo "== usage errors =="
# usage_error <what> <reason pattern> <label>: the run just made was a usage
# error (exit 2), said why, and left no object with that label.
usage_error()
{
    check "$1 is a usage error (exit 2)" test "$STATUS" -eq 2
    check "$1: the tool says why" grep -q -E -e "$2" "$WORK/out"
    n="$(objects "$3")"
    check "$1: no object is left" test "$n" -eq 0
}
import "$PIN" "$WORK/p256.pem" --label no-usage
usage_error "a missing usage" '^usage:' no-usage
import "$PIN" "$WORK/p256.pem" --blob "$WORK/other.blob" --usage sign
usage_error "--blob with a usage" '^usage:' none
check "--blob with a usage writes no blob" test ! -e "$WORK/other.blob"
import "$PIN" "$WORK/p256.pem" --usage sign --label bad-id --id 0g
usage_error "an ID that is not hex" '--id 0g is not hex' bad-id
import "$PIN" "$WORK/p256.pem" --usage sign --label bad-slot --slot first
usage_error "a slot that is not a number" '--slot first is not a number' bad-slot

if [ "$FAILS" -ne 0 ]; then
    echo "IMPORT_TOOL FAIL ($FAILS of $CHECKS checks failed, $SKIPS skipped)"
    exit 1
fi
echo "IMPORT_TOOL OK ($CHECKS checks, $SKIPS skipped)"
