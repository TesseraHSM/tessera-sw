#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# Tests the key import tool (tools/tsra_pkcs11_import.c) against the module
# and the simulator. Round trips: host keys are imported, used on the token
# through OpenSC pkcs11-tool and checked on the host. RSA-2048, RSA-3072 and
# RSA-4096 keys each sign (the host verifies) and decrypt (the host's OAEP
# message), and an RSA-2048 key with a 4-byte public exponent signs. P-256,
# P-384 and P-521 keys each sign (the host verifies) and derive (listed with
# that usage alone), and a P-256 key stored with a compressed point, explicit
# parameters and no public key signs. The tool reports the ID it was given, a
# 300-byte one included, or the one the module chose. Refusals (exit 1, the
# reason printed, no object left): a wrong PIN, a PIN line too long or with a
# NUL byte, a file without a key, an encrypted key (an empty passphrase too),
# RSA-1024, an RSA-2048 key of three primes or with a 5-byte public exponent,
# P-224, Ed25519 and a usage that does not suit the key. Usage errors (exit 2): a missing usage, an ID that
# is not hex and a slot that is not a number.
#
#   import_tool_test.sh <module.so>
#
# TSRA_PKCS11_IMPORT names the tool; by default it is the one the CMake build
# puts next to the module. The module takes its device settings from the
# environment; the script gives it a fresh file store. The partition must be
# provisioned with the test PIN already (a wrong PIN on a fresh partition
# would provision it). TSRA_PKCS11_TEST_PIN overrides the simulator PIN 1234.
# The last line counts the checks and the ones skipped: OpenSC before 0.26
# passes no OAEP source, so its pkcs11-tool cannot run the OAEP round trips.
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
        { cat "$WORK/list" >&2; echo "import_tool_test: cannot list the token's objects" >&2; exit 1; }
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

# imported <what> <label>: the import just made succeeded and left a private
# and a public key with that label.
imported()
{
    check "$1 imports" test "$STATUS" -eq 0
    n="$(objects "$2")"
    check "$1: the import leaves a private and a public key" test "$n" -eq 2
}

# The matrix: each RSA size signs and decrypts, each curve signs and derives.
# A key does one of them, so each host key is imported once per use.
for bits in 2048 3072 4096; do
    host_key RSA "rsa$bits" -pkeyopt "rsa_keygen_bits:$bits"
    openssl pkey -in "$WORK/rsa$bits.pem" -pubout -out "$WORK/rsa$bits.pub"
    import "$PIN" "$WORK/rsa$bits.pem" --usage sign --label "imp-rsa$bits-sign" --id "0a$bits"
    imported "an RSA-$bits key to sign" "imp-rsa$bits-sign"
    check "the tool reports the given ID 0a$bits" grep -q "with ID 0a$bits\$" "$WORK/out"
    check "the RSA-$bits key signs SHA256-RSA-PKCS on the token" \
        p11 --sign --mechanism SHA256-RSA-PKCS --id "0a$bits" -i "$WORK/msg" -o "$WORK/rsa$bits.sig"
    check "the RSA-$bits signature verifies with the host's public key" \
        openssl dgst -sha256 -verify "$WORK/rsa$bits.pub" -signature "$WORK/rsa$bits.sig" "$WORK/msg"

    import "$PIN" "$WORK/rsa$bits.pem" --usage decrypt --label "imp-rsa$bits-dec" --id "0b$bits"
    imported "an RSA-$bits key to decrypt" "imp-rsa$bits-dec"
    openssl pkeyutl -encrypt -pubin -inkey "$WORK/rsa$bits.pub" -pkeyopt rsa_padding_mode:oaep \
        -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256 -in "$WORK/msg" -out "$WORK/msg.enc"
    rm -f "$WORK/msg.dec"
    oaep_status=0
    p11 --decrypt --mechanism RSA-PKCS-OAEP --hash-algorithm SHA256 --mgf MGF1-SHA256 \
        --id "0b$bits" -i "$WORK/msg.enc" -o "$WORK/msg.dec" > "$WORK/oaep" 2>&1 || oaep_status=$?
    if grep -q 'source_type=0' "$WORK/oaep"; then
        # OpenSC before 0.26 passes no OAEP source; PKCS#11 and the token need
        # CKZ_DATA_SPECIFIED.
        echo "  skip : the RSA-$bits OAEP round trip (this pkcs11-tool sets no OAEP source)"
        SKIPS=$((SKIPS + 1))
    else
        check "the RSA-$bits key decrypts the host's OAEP message on the token" \
            test "$oaep_status" -eq 0 -a -s "$WORK/msg.dec"
        check "the RSA-$bits decryption is the host's message" cmp -s "$WORK/msg" "$WORK/msg.dec"
    fi
done

# The device's longest public exponent is 4 bytes (16777217 = 0x01000001).
host_key RSA rsa-exp4 -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_keygen_pubexp:16777217
check "the host key's public exponent is 0x01000001" \
    grep -q '^publicExponent: 16777217 ' <(openssl pkey -in "$WORK/rsa-exp4.pem" -noout -text)
import "$PIN" "$WORK/rsa-exp4.pem" --usage sign --label imp-exp4 --id 0a04
imported "an RSA-2048 key with a 4-byte public exponent" imp-exp4
openssl pkey -in "$WORK/rsa-exp4.pem" -pubout -out "$WORK/rsa-exp4.pub"
check "the key with a 4-byte public exponent signs on the token" \
    p11 --sign --mechanism SHA256-RSA-PKCS --id 0a04 -i "$WORK/msg" -o "$WORK/exp4.sig"
check "its signature verifies with the host's public key" \
    openssl dgst -sha256 -verify "$WORK/rsa-exp4.pub" -signature "$WORK/exp4.sig" "$WORK/msg"

# pkcs11-tool cannot run the token's ECDH (it asks for a secret it can read,
# and the secret stays on the device), so a key that derives is checked by its
# usage; the functional suite derives with unwrapped keys.
for pair in 256:SHA256 384:SHA384 521:SHA512; do
    size="${pair%%:*}"
    hash="${pair##*:}"
    host_key EC "p$size" -pkeyopt "ec_paramgen_curve:P-$size"
    openssl pkey -in "$WORK/p$size.pem" -pubout -out "$WORK/p$size.pub"
    import "$PIN" "$WORK/p$size.pem" --usage sign --label "imp-p$size-sign" --id "c$size"
    imported "a P-$size key to sign" "imp-p$size-sign"
    check "the P-$size key signs ECDSA-$hash on the token" \
        p11 --sign --mechanism "ECDSA-$hash" --signature-format openssl --id "c$size" \
        -i "$WORK/msg" -o "$WORK/p$size.sig"
    check "the P-$size signature verifies with the host's public key" \
        openssl dgst "-${hash,,}" -verify "$WORK/p$size.pub" -signature "$WORK/p$size.sig" "$WORK/msg"

    import "$PIN" "$WORK/p$size.pem" --usage derive --label "imp-p$size-derive" --id "d$size"
    imported "a P-$size key to derive" "imp-p$size-derive"
    p11 --list-objects --type privkey --id "d$size" > "$WORK/derive" 2>&1 ||
        { cat "$WORK/derive" >&2; echo "import_tool_test: cannot list the derive key" >&2; exit 1; }
    check "the P-$size key derives and does nothing else" grep -q 'Usage: *derive$' "$WORK/derive"
done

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
openssl ec -in "$WORK/p256.pem" -conv_form compressed -param_enc explicit -no_public \
    -out "$WORK/p256-odd.pem" 2> /dev/null
import "$PIN" "$WORK/p256-odd.pem" --usage sign --label imp-odd --id 0a05
check "a P-256 key with a compressed point, explicit parameters and no public key imports" \
    test "$STATUS" -eq 0
check "that key signs ECDSA-SHA256 on the token" \
    p11 --sign --mechanism ECDSA-SHA256 --signature-format openssl --id 0a05 \
    -i "$WORK/msg" -o "$WORK/odd.sig"
check "its signature verifies with the host's public key" \
    openssl dgst -sha256 -verify "$WORK/p256.pub" -signature "$WORK/odd.sig" "$WORK/msg"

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
wrong_pin=9999
[ "$PIN" != "$wrong_pin" ] || wrong_pin=8888
import "$wrong_pin" "$WORK/p256.pem" --usage sign --label bad-pin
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
openssl pkey -in "$WORK/p256.pem" -aes256 -passout pass: -out "$WORK/enc-empty.pem"
import "$PIN" "$WORK/enc-empty.pem" --usage sign --label bad-enc-empty
refused "a key encrypted with an empty passphrase" 'holds no PEM private key' bad-enc-empty
host_key RSA rsa1024 -pkeyopt rsa_keygen_bits:1024
import "$PIN" "$WORK/rsa1024.pem" --usage sign --label bad-1024
refused "an RSA-1024 key" 'RSA key of 1024 bits is not supported' bad-1024
host_key RSA rsa3p -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_keygen_primes:3
import "$PIN" "$WORK/rsa3p.pem" --usage sign --label bad-3p
refused "an RSA-2048 key of three primes" 'more than two primes is not supported' bad-3p
host_key RSA rsa-exp5 -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_keygen_pubexp:4294967311
import "$PIN" "$WORK/rsa-exp5.pem" --usage sign --label bad-exp
refused "an RSA-2048 key with a 5-byte public exponent" 'public exponent of more than 4 bytes' bad-exp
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
import "$PIN" "$WORK/p256.pem" --usage sign --label bad-id --id 0g
usage_error "an ID that is not hex" '--id 0g is not hex' bad-id
import "$PIN" "$WORK/p256.pem" --usage sign --label bad-slot --slot first
usage_error "a slot that is not a number" '--slot first is not a number' bad-slot

if [ "$FAILS" -ne 0 ]; then
    echo "IMPORT_TOOL FAIL ($FAILS of $CHECKS checks failed, $SKIPS skipped)"
    exit 1
fi
echo "IMPORT_TOOL OK ($CHECKS checks, $SKIPS skipped)"
