#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# Prepares the token for pkcs11-provider's test suite in place of the suite's
# own setup.sh, which initialises a software token with a Security Officer,
# generates RSA keys and EC keys that both sign and derive, and imports keys
# in clear: none of which this token does. This script makes the objects the
# tests look for the way the token allows, under the suite's labels and IDs:
#
#   caCert      RSA-2048, imported, signs; self-signed CA certificate
#   testCert    RSA-2048, imported, signs; certificate from caCert
#   ecCert      EC P-256, generated, signs; certificate from caCert
#   ecPeerCert  EC P-256, generated, signs; self-signed certificate
#   testCert2   RSA-2048, imported, signs; certificate; public key deleted
#   ecCert2     EC P-384, generated, signs; certificate; public key deleted
#   oaepKey     RSA-2048, imported, decrypts
#
# The certificates are signed on the token, through the provider, and stored
# as certificate objects. Every key type and usage the token lacks stays
# unset in testvars (Ed25519, Ed448, X25519, X448, ML-DSA, ML-KEM, keys with
# CKA_ALWAYS_AUTHENTICATE or a CKA_ALLOWED_MECHANISMS list, PKCS#1 v1.5
# encryption, symmetric keys), so the tests that need them skip those parts.
#
#   setup.sh <module.so> <import-tool> <provider.so> <tests-src-dir> <tests-build-dir>
#
# Writes <tests-build-dir>/tsra/testvars, which the suite's test-wrapper
# sources for the test names ending in -tsra.t, and the openssl.cnf it names.
# An RSA key signs or decrypts, never both, so <tests-build-dir>/tsra.decrypt/
# testvars (for -tsra.decrypt.t) names oaepKey as the test RSA key instead.
# The module takes its settings from the environment; it must keep token
# objects in files (TSRA_PKCS11_PERSIST=1), so they outlive this process.
# TSRA_PKCS11_TEST_PIN overrides the simulator PIN 1234; the suite types it
# into a Tcl expect script, so it holds no ", $, [ or \.
set -euo pipefail
umask 077 # the PIN lands in files here

MOD="${1:?usage: $0 <module.so> <import-tool> <provider.so> <tests-src-dir> <tests-build-dir>}"
IMPORT="${2:?usage: $0 <module.so> <import-tool> <provider.so> <tests-src-dir> <tests-build-dir>}"
PROV="${3:?usage: $0 <module.so> <import-tool> <provider.so> <tests-src-dir> <tests-build-dir>}"
SRCDIR="${4:?usage: $0 <module.so> <import-tool> <provider.so> <tests-src-dir> <tests-build-dir>}"
BLDDIR="${5:?usage: $0 <module.so> <import-tool> <provider.so> <tests-src-dir> <tests-build-dir>}"
PIN="${TSRA_PKCS11_TEST_PIN:-1234}"
[ "${TSRA_PKCS11_PERSIST:-}" = 1 ] || { echo "setup: TSRA_PKCS11_PERSIST must be 1" >&2; exit 1; }
case "$PIN" in
    *[\"\$\[\\]*)
        echo "setup: the PIN holds \", \$, [ or \\, which the suite's expect scripts cannot type" >&2
        exit 1
        ;;
esac

# pct <text>: every byte percent-encoded, so a URI carries it unchanged.
pct()
{
    printf '%s' "$1" | od -An -v -tx1 | tr -d ' \n' | sed 's/../%&/g'
}
PINURI="$(pct "$PIN")"

DIR="$BLDDIR/tsra"
rm -rf "$DIR" "$BLDDIR/tsra.decrypt"
mkdir -p "$DIR"
TOKENLABEL="$(pkcs11-tool --module "$MOD" -L | sed -n 's/^ *token label *: *//p')"
TOKENLABEL="${TOKENLABEL%%$'\n'*}" # the first slot
[ -n "$TOKENLABEL" ] || { echo "setup: the module shows no token" >&2; exit 1; }
TOKENLABELURI="$(pct "$TOKENLABEL")"

printf '%s\n' "$PIN" > "$DIR/pinfile.txt"
head -c 2048 /dev/urandom > "$DIR/noisefile.bin"
head -c 65536 /dev/urandom > "$DIR/64krandom.bin"
# The suite's template, so the tests find the commented-out options they edit.
sed -e "s|@libtoollibs@/pkcs11@SHARED_EXT@|$PROV|" \
    -e "s|@testsblddir@|$BLDDIR|g" \
    -e "s|@testsdir@|$DIR|g" \
    -e "s|@PINFILE@|$DIR/pinfile.txt|g" \
    -e "s|##TOKENOPTIONS||" \
    "$SRCDIR/openssl.cnf.in" > "$DIR/openssl.cnf"

# p11 <args...>: pkcs11-tool, logged in, on this module.
p11()
{
    pkcs11-tool --module "$MOD" --login --pin "$PIN" "$@"
}

# ossl <args...>: openssl with the provider in front of the module.
ossl()
{
    OPENSSL_CONF="$DIR/openssl.cnf" PKCS11_PROVIDER_MODULE="$MOD" openssl "$@"
}

# rsa_key <label> <id> [usage]: a host RSA-2048 key, imported to sign (or
# for the usage given); the PEM goes.
rsa_key()
{
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$DIR/$1.pem" 2> /dev/null ||
        { echo "setup: cannot generate the RSA key $1" >&2; exit 1; }
    printf '%s\n' "$PIN" | "$IMPORT" --module "$MOD" --key "$DIR/$1.pem" --usage "${3:-sign}" \
        --label "$1" --id "$2"
    rm -f "$DIR/$1.pem"
}

# ec_key <label> <id> <curve>: an EC key pair generated on the token, to sign.
ec_key()
{
    p11 --keypairgen --key-type "EC:$3" --usage-sign --label "$1" --id "$2"
}

# cert <label> <id> <subject> <signer label> <extensions>: a certificate for
# the key <label>, signed on the token by <signer label>, stored as an object.
# Its issuer is its own subject, so one signed by caCert does not chain to
# caCert. pkcs11-provider's own tests/setup.sh signs the same way (-signkey in
# its ca_sign), and its suite runs against such certificates.
SERIAL=0
cert()
{
    SERIAL=$((SERIAL + 1))
    ossl x509 -new -subj "$3" -days 365 -set_serial "$SERIAL" \
        -extensions "$5" -extfile "$DIR/openssl.cnf" -outform DER -out "$DIR/$1.crt" \
        -force_pubkey "pkcs11:object=$1;token=$TOKENLABELURI;type=public" \
        -signkey "pkcs11:object=$4;token=$TOKENLABELURI;type=private"
    p11 --write-object "$DIR/$1.crt" --type cert --label "$1" --id "$2"
}

echo "== keys and certificates for pkcs11-provider's suite =="
rsa_key caCert 0000
cert caCert 0000 "/CN=Issuer/" caCert v3_ca
openssl x509 -inform DER -in "$DIR/caCert.crt" -out "$DIR/caCert.pem"
rsa_key testCert 0001
cert testCert 0001 "/O=PKCS11 Provider/CN=My Test Cert/" caCert v3_req
ec_key ecCert 0002 secp256r1
cert ecCert 0002 "/O=PKCS11 Provider/CN=My EC Cert/" caCert v3_req
ec_key ecPeerCert 0003 secp256r1
cert ecPeerCert 0003 "/CN=My Peer EC Cert/" ecPeerCert v3_ca
rsa_key testCert2 0004
cert testCert2 0004 "/O=PKCS11 Provider/CN=My Test Cert 2/" caCert v3_req
p11 --delete-object --type pubkey --id 0004
ec_key ecCert2 0005 secp384r1
cert ecCert2 0005 "/O=PKCS11 Provider/CN=My EC Cert 2/" caCert v3_req
p11 --delete-object --type pubkey --id 0005
rsa_key oaepKey 0006 decrypt
p11 --list-objects

# var <name> <value>: an export line that gives <value> back unchanged when
# the suite sources it.
var()
{
    printf 'export %s=%q\n' "$1" "$2"
}

# uris <prefix> <suffix> <id>: the URI variables the tests read for one key,
# named as the suite's own setup names them.
uris()
{
    local id="%${3:0:2}%${3:2:2}"
    var "${1}BASE${2}URIWITHPINVALUE" "pkcs11:id=$id?pin-value=$PINURI"
    var "${1}BASE${2}URIWITHPINSOURCE" "pkcs11:id=$id?pin-source=file:$DIR/pinfile.txt"
    var "${1}BASE${2}URI" "pkcs11:id=$id"
    var "${1}PUB${2}URI" "pkcs11:type=public;id=$id"
    var "${1}PRI${2}URI" "pkcs11:type=private;id=$id"
}

{
    var P11LIB "$MOD"
    var TOKENTYPE tsra
    var TOKENLABEL "$TOKENLABEL"
    var PKCS11_PROVIDER_MODULE "$MOD"
    var PPDBGFILE "$DIR/p11prov-debug.log"
    var PKCS11_PROVIDER_DEBUG "file:$DIR/p11prov-debug.log"
    var OPENSSL_CONF "$DIR/openssl.cnf"
    var TESTSSRCDIR "$SRCDIR"
    var TESTBLDDIR "$BLDDIR"
    for flag in ED25519 ED448 X25519 X448 ML_DSA ML_KEM RSA_PKCS1_ENCRYPTION \
        RSA_KEYGEN_PUBLIC_EXPONENT TLSFUZZER ALLOWED_MECHANISMS SKEY SYMMETRIC; do
        var "SUPPORT_$flag" 0
    done
    var TMPPDIR "$DIR"
    var TOKDIR "$DIR"
    var PINVALUE "$PIN"
    var SEEDFILE "$DIR/noisefile.bin"
    var RAND64FILE "$DIR/64krandom.bin"
    var CACRT "$DIR/caCert.pem"
    uris CA "" 0000
    var CACRTURI "pkcs11:type=cert;object=caCert"
    uris "" "" 0001
    var CRTURI "pkcs11:type=cert;object=testCert"
    uris EC "" 0002
    var ECCRTURI "pkcs11:type=cert;object=ecCert"
    uris ECPEER "" 0003
    var ECPEERCRTURI "pkcs11:type=cert;object=ecPeerCert"
    uris "" 2 0004 | grep -v PUB2URI # its public key is gone
    var CRT2URI "pkcs11:type=cert;object=testCert2"
    uris EC 2 0005 | grep -v PUB2URI
    var ECCRT2URI "pkcs11:type=cert;object=ecCert2"
} > "$DIR/testvars"
mkdir -p "$BLDDIR/tsra.decrypt"
{
    cat "$DIR/testvars"
    uris "" "" 0006
} > "$BLDDIR/tsra.decrypt/testvars"
(
    # shellcheck disable=SC1091 # written above
    source "$DIR/testvars"
    [ "$PINVALUE" = "$PIN" ]
) || { echo "setup: testvars does not give the PIN back" >&2; exit 1; }
echo "setup: wrote $DIR/testvars and $BLDDIR/tsra.decrypt/testvars"
