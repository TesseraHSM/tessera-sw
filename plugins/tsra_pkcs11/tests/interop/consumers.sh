#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# Interop smokes with the PKCS#11 consumers of the distribution, judged by
# their output (grep), never by their exit status alone:
#
#   consumers.sh gnutls <module.so>   p11tool lists the token and generates
#                                     an EC key with GnuTLS's own template,
#                                     certtool signs its certificate on the
#                                     token, and gnutls-serv serves TLS 1.3
#                                     with it to gnutls-cli; OpenSC's
#                                     pkcs11-spy must log a C_SignInit for the
#                                     handshake, so only the token can have
#                                     signed
#   consumers.sh nss <module.so>      modutil adds the module to a database;
#                                     certutil makes a certificate request
#                                     with an EC key generated to sign only
#                                     (its key-usage flags); NSS's default EC
#                                     key, which also derives, an RSA key and
#                                     a PKCS#12 import are refused, and no key
#                                     but the EC one is left on the token
#   consumers.sh p11-kit <module.so>  the module registered in a private
#                                     p11-kit configuration (as root, in the
#                                     system's, for the run) shows in
#                                     p11-kit list-modules, and p11tool finds
#                                     the token through that registration
#
# The module takes its device settings from the environment (TSRA_DDI_ARGS,
# TSRA_PKCS11_ID, TSRA_PKCS11_OBK_PATH); the script gives it a fresh file
# store. TSRA_PKCS11_TEST_PIN overrides the simulator PIN 1234; PKCS11_SPY
# overrides the path of OpenSC's pkcs11-spy.so (by default in the library
# directory that holds OpenSSL's module directory, the multiarch one on
# Debian and Ubuntu).
set -euo pipefail

CHECK="${1:?usage: $0 gnutls|nss|p11-kit <module.so>}"
MOD="${2:?usage: $0 gnutls|nss|p11-kit <module.so>}"
PIN="${TSRA_PKCS11_TEST_PIN:-1234}"
SPY="${PKCS11_SPY:-$(dirname "$(openssl version -m | sed -E 's/^MODULESDIR: "(.*)"$/\1/')")/pkcs11-spy.so}"
WORK="$(mktemp -d)"
SERVER_PID=""
MODULE_FILE=""
CREATED_DIRS=() # system directories this run made, innermost first
trap '[ -z "$SERVER_PID" ] || kill "$SERVER_PID" 2>/dev/null || true
    [ -z "$MODULE_FILE" ] || rm -f "$MODULE_FILE"
    for d in "${CREATED_DIRS[@]}"; do rmdir "$d" 2>/dev/null || true; done
    rm -rf "$WORK"' EXIT
[ -f "$MOD" ] || { echo "consumers: module not found: $MOD" >&2; exit 1; }
MOD="$(cd "$(dirname "$MOD")" && pwd)/$(basename "$MOD")"
export TSRA_PKCS11_PERSIST=1
export TSRA_PKCS11_STORE_DIR="$WORK/store" # not pre-created: the module creates it
TOKEN="$(pkcs11-tool --module "$MOD" -L | sed -n 's/^ *token label *: *//p')"
TOKEN="${TOKEN%%$'\n'*}" # the first slot
[ -n "$TOKEN" ] || { echo "consumers: the module shows no token" >&2; exit 1; }

# expect <file> <pattern> <what>: fail with the file unless it holds the pattern.
expect()
{
    grep -q -E "$2" "$1" || { cat "$1"; echo "consumers $CHECK: $3" >&2; exit 1; }
}

case "$CHECK" in
    gnutls)
        [ -f "$SPY" ] || { echo "consumers gnutls: no pkcs11-spy at $SPY" >&2; exit 1; }
        export GNUTLS_PIN="$PIN"
        url="pkcs11:token=${TOKEN// /%20}"
        p11tool --provider "$MOD" --list-tokens > "$WORK/tokens" 2>&1 || true
        cat "$WORK/tokens"
        expect "$WORK/tokens" "Label: $TOKEN" "p11tool does not list the token"
        # GnuTLS asks for a signing key only, which the token makes.
        p11tool --provider "$MOD" --login --generate-privkey ECDSA --curve secp256r1 \
            --label gnutls-ec --id 01 "$url" > "$WORK/keygen" 2>&1 || true
        cat "$WORK/keygen"
        expect "$WORK/keygen" 'BEGIN PUBLIC KEY' "p11tool did not generate an EC key"
        key="$url;object=gnutls-ec;type=private"
        printf 'cn = localhost\ndns_name = localhost\nexpiration_days = 1\ntls_www_server\nsigning_key\n' \
            > "$WORK/template"
        certtool --provider "$MOD" --generate-self-signed --load-privkey "$key" \
            --template "$WORK/template" --outfile "$WORK/cert.pem" > "$WORK/certtool" 2>&1 || true
        expect "$WORK/cert.pem" 'BEGIN CERTIFICATE' "certtool did not sign a certificate on the token"
        port=""
        while [ -z "$port" ]; do
            port=$((20000 + RANDOM % 40000))
            if (exec 3<> "/dev/tcp/127.0.0.1/$port") 2> /dev/null; then
                port="" # taken
            fi
        done
        PKCS11SPY="$MOD" PKCS11SPY_OUTPUT="$WORK/spy.log" gnutls-serv --provider "$SPY" \
            --x509certfile "$WORK/cert.pem" --x509keyfile "$key" -p "$port" --echo \
            > "$WORK/server" 2>&1 &
        SERVER_PID=$!
        for _ in $(seq 100); do
            (exec 3<> "/dev/tcp/127.0.0.1/$port") 2> /dev/null && break
            kill -0 "$SERVER_PID" 2> /dev/null || { cat "$WORK/server"; echo "(gnutls-serv exited)"; exit 1; }
            sleep 0.1
        done
        before="$(grep -c 'C_SignInit' "$WORK/spy.log" || true)"
        echo "served by the token" | timeout 30 gnutls-cli --x509cafile "$WORK/cert.pem" -p "$port" localhost \
            --priority 'NORMAL:-VERS-ALL:+VERS-TLS1.3' > "$WORK/client" 2>&1 || true
        after="$(grep -c 'C_SignInit' "$WORK/spy.log" || true)"
        grep -E 'Description|Handshake was completed|served by the token' "$WORK/client" || true
        expect "$WORK/client" '\(TLS1.3-X.509\)-.*-\(ECDSA-SECP256R1-SHA256\)' "no TLS 1.3 handshake"
        expect "$WORK/client" '^served by the token' "gnutls-serv did not echo the message"
        [ "$after" -gt "$before" ] || { echo "consumers gnutls: the handshake was not signed on the token" >&2; exit 1; }
        # A server that died after the handshake fails too; on SIGTERM it
        # exits 1 and says so.
        kill -0 "$SERVER_PID" 2> /dev/null ||
            { cat "$WORK/server"; echo "consumers gnutls: gnutls-serv died" >&2; exit 1; }
        kill "$SERVER_PID"
        wait "$SERVER_PID" || true
        SERVER_PID=""
        expect "$WORK/server" '^Exiting via signal 15$' "gnutls-serv did not shut down cleanly"
        ;;
    nss)
        db="sql:$WORK/db"
        mkdir "$WORK/db"
        echo "$PIN" > "$WORK/pin"
        head -c 2048 /dev/urandom > "$WORK/noise" # certutil's seed file
        certutil -N -d "$db" --empty-password
        modutil -dbdir "$db" -add tsra -libfile "$MOD" -force > "$WORK/modutil" 2>&1 || true
        modutil -dbdir "$db" -list >> "$WORK/modutil" 2>&1 || true
        sed -n '/tsra/,/status/p' "$WORK/modutil"
        expect "$WORK/modutil" 'Module "tsra" added to database' "modutil did not add the module"
        expect "$WORK/modutil" 'status: loaded' "NSS did not load the module"
        # request <name> <certutil key options...>: a certificate request with
        # a key certutil generates on the token.
        request()
        {
            local name="$1"
            shift
            certutil -R -d "$db" -h "$TOKEN" -f "$WORK/pin" -z "$WORK/noise" -s "CN=nss-$name" \
                -o "$WORK/$name.req" "$@" > "$WORK/$name.log" 2>&1 || true
            sed 's/^/  /' "$WORK/$name.log"
        }
        request ec -k ec -q nistp256 --keyOpFlagsOn sign --keyOpFlagsOff derive
        openssl req -inform DER -in "$WORK/ec.req" -verify -noout > "$WORK/ec.verify" 2>&1 || true
        expect "$WORK/ec.verify" 'verify OK' "no request signed by a token EC key that signs only"
        request ec-both -k ec -q nistp256
        expect "$WORK/ec-both.log" 'unable to generate key' "an EC key that also derives was not refused"
        request rsa -k rsa -g 2048
        expect "$WORK/rsa.log" 'unable to generate key' "RSA key generation was not refused"
        openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/p12.key" -subj /CN=nss-p12 -days 1 \
            -out "$WORK/p12.crt" 2> /dev/null
        openssl pkcs12 -export -inkey "$WORK/p12.key" -in "$WORK/p12.crt" -passout pass:p12 \
            -out "$WORK/key.p12"
        pk12util -i "$WORK/key.p12" -d "$db" -h "$TOKEN" -k "$WORK/pin" -W p12 > "$WORK/pk12util" 2>&1 || true
        cat "$WORK/pk12util"
        expect "$WORK/pk12util" 'SEC_ERROR_PKCS12_UNABLE_TO_IMPORT_KEY' "the PKCS#12 key import was not refused"
        certutil -K -d "$db" -h "$TOKEN" -f "$WORK/pin" > "$WORK/keys" 2>&1 || true
        cat "$WORK/keys"
        expect "$WORK/keys" '^< *0> ec ' "the EC key is not on the token"
        [ "$(grep -c -E '^< *[0-9]+> ' "$WORK/keys" || true)" -eq 1 ] ||
            { echo "consumers nss: the token holds a key other than the EC one" >&2; exit 1; }
        ;;
    p11-kit)
        # p11-kit reads a user's modules from $HOME/.config/pkcs11/modules,
        # but no user configuration in a process that runs as root (the CI
        # container): there the file goes into the system's directory, for
        # this run only.
        name="tsra-check-$$"
        dir="$WORK/home/.config/pkcs11/modules"
        if [ "$(id -u)" -eq 0 ]; then
            dir=/etc/pkcs11/modules
            for d in /etc/pkcs11 /etc/pkcs11/modules; do
                [ -d "$d" ] || CREATED_DIRS=("$d" "${CREATED_DIRS[@]}")
            done
        fi
        mkdir -p "$dir"
        MODULE_FILE="$dir/$name.module"
        printf 'module: %s\n' "$MOD" > "$MODULE_FILE"
        HOME="$WORK/home" p11-kit list-modules > "$WORK/modules" 2>&1 || true
        sed -n "/^module: $name\$/,/^module: /p" "$WORK/modules"
        expect "$WORK/modules" "^module: $name\$" "p11-kit does not list the module"
        expect "$WORK/modules" "^ +token: $TOKEN\$" "p11-kit does not show the token"
        HOME="$WORK/home" p11tool --list-tokens > "$WORK/tokens" 2>&1 || true
        expect "$WORK/tokens" "Module: $MOD" "p11tool does not find the token through p11-kit"
        ;;
    *)
        echo "usage: $0 gnutls|nss|p11-kit <module.so>" >&2
        exit 2
        ;;
esac
echo "consumers $CHECK: OK"
