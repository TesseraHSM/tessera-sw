#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# Interop check: nginx serves TLS 1.3 with token keys through pkcs11-provider,
# and curl checks the handshakes. One key is an EC P-256 key the token
# generates (signing only), the other an RSA-2048 key from the host that the
# import tool brings in by unwrap. Both certificates are signed on the token
# through the provider and stored on it. nginx 1.28 loads a provider key only
# from a file, so each key is named by a PEM file that holds its pkcs11 URI
# (the provider writes it). nginx runs as it would in production, a master
# with two workers; the provider initialises the module again in each worker.
# The provider's debug log must show a C_SignInit for each handshake, so a
# signature made anywhere but on the token cannot pass.
#
#   nginx.sh <module.so> [provider.so]
#
# The module takes its device settings from the environment (TSRA_DDI_ARGS,
# TSRA_PKCS11_ID, TSRA_PKCS11_OBK_PATH) or the file TSRA_PKCS11_CONF names;
# the script gives it a fresh file store. provider.so defaults to pkcs11.so
# in OpenSSL's module directory.
# TSRA_PKCS11_TEST_PIN overrides the simulator PIN 1234, TSRA_PKCS11_IMPORT
# the import tool (the one the CMake build puts next to the module).
# TSRA_PKCS11_RESILIENCY_DIR, the device's recovery directory, must be set.
set -euo pipefail

MOD="${1:?usage: $0 <module.so> [provider.so]}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NAME=nginx
# shellcheck source=SCRIPTDIR/../lib.sh
source "$HERE/../lib.sh"
PROV="${2:-$(openssl version -m | sed -E 's/^MODULESDIR: "(.*)"$/\1/')/pkcs11.so}"
WORK="$(mktemp -d)"
NGINX_PID=""
trap '[ -z "$NGINX_PID" ] || kill "$NGINX_PID" 2>/dev/null || true; rm -rf "$WORK"' EXIT
MOD="$(module_path "$MOD")"
[ -f "$PROV" ] || fail "no provider at $PROV"
IMPORT="${TSRA_PKCS11_IMPORT:-$(dirname "$MOD")/tsra_pkcs11_import}"
[ -x "$IMPORT" ] || fail "no import tool at $IMPORT"

export TSRA_PKCS11_PERSIST=1
export TSRA_PKCS11_STORE_DIR="$WORK/store" # not pre-created: the module creates it
(umask 077; printf '%s\n' "$PIN" > "$WORK/pin")
cat > "$WORK/openssl.cnf" <<CNF
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect
[default_sect]
activate = 1
[pkcs11_sect]
module = $PROV
pkcs11-module-path = $MOD
pkcs11-module-token-pin = file:$WORK/pin
pkcs11-module-encode-provider-uri-to-pem = true
activate = 1
CNF
export OPENSSL_CONF="$WORK/openssl.cnf"
export PKCS11_PROVIDER_DEBUG="file:$WORK/provider.log,level:2"

echo "== token keys and certificates =="
pkcs11-tool --module "$MOD" --login --pin "$PIN" --keypairgen --key-type EC:prime256v1 \
    --usage-sign --label nginx-ec --id 01 > /dev/null || { echo "(EC key generation failed)"; exit 1; }
OPENSSL_CONF=/dev/null openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out "$WORK/rsa.pem" 2> /dev/null || { echo "(cannot generate the RSA key)"; exit 1; }
printf '%s\n' "$PIN" | "$IMPORT" --module "$MOD" --key "$WORK/rsa.pem" \
    --usage sign --label nginx-rsa --id 02 || { echo "(RSA key import failed)"; exit 1; }
rm -f "$WORK/rsa.pem"
for key in ec rsa; do
    uri="pkcs11:object=nginx-$key;type=private"
    openssl req -new -x509 -key "$uri" -subj /CN=localhost -addext subjectAltName=DNS:localhost \
        -days 1 -out "$WORK/$key.crt" || { echo "($key certificate failed)"; exit 1; }
    openssl x509 -in "$WORK/$key.crt" -outform DER -out "$WORK/$key.der"
    pkcs11-tool --module "$MOD" --login --pin "$PIN" --write-object "$WORK/$key.der" \
        --type cert --label "nginx-$key" --id "$([ $key = ec ] && echo 01 || echo 02)" > /dev/null ||
        { echo "($key certificate not stored)"; exit 1; }
    openssl pkey -in "$uri" -out "$WORK/$key.key" || { echo "($key URI file failed)"; exit 1; }
    grep -q 'BEGIN PKCS#11 PROVIDER URI' "$WORK/$key.key" ||
        { echo "($WORK/$key.key holds no pkcs11 URI)"; exit 1; }
done
pkcs11-tool --module "$MOD" --list-objects --type cert

# free_port: a loopback port nothing listens on.
free_port()
{
    local port
    while :; do
        port=$((20000 + RANDOM % 40000))
        (exec 3<> "/dev/tcp/127.0.0.1/$port") 2> /dev/null || { echo "$port"; return; }
    done
}
EC_PORT="$(free_port)"
RSA_PORT="$(free_port)"
[ "$EC_PORT" != "$RSA_PORT" ] || RSA_PORT="$(free_port)"

echo "== nginx =="
mkdir -p "$WORK/tmp"
{
    # Workers run as root only where the master does; any other user could
    # not read the store or the owner backup key.
    [ "$(id -u)" -ne 0 ] || echo "user root root;"
    cat <<CONF
worker_processes 2;
pid $WORK/nginx.pid;
error_log $WORK/error.log info;
# nginx clears the workers' environment; the module and the provider in
# each worker need these.
env OPENSSL_CONF;
env PKCS11_PROVIDER_DEBUG;
env TSRA_DDI_ARGS;
env TSRA_PKCS11_CONF;
env TSRA_PKCS11_DEBUG;
env TSRA_PKCS11_ID;
env TSRA_PKCS11_OBK_PATH;
env TSRA_PKCS11_PERSIST;
env TSRA_PKCS11_PIN;
env TSRA_PKCS11_RESILIENCY_DIR;
env TSRA_PKCS11_STORE_DIR;
events {}
http {
    access_log $WORK/access.log;
    client_body_temp_path $WORK/tmp/body;
    proxy_temp_path $WORK/tmp/proxy;
    fastcgi_temp_path $WORK/tmp/fastcgi;
    uwsgi_temp_path $WORK/tmp/uwsgi;
    scgi_temp_path $WORK/tmp/scgi;
    ssl_protocols TLSv1.3;
    server {
        listen 127.0.0.1:$EC_PORT ssl;
        ssl_certificate $WORK/ec.crt;
        ssl_certificate_key $WORK/ec.key;
        location / { return 200 "served with a token key\n"; }
    }
    server {
        listen 127.0.0.1:$RSA_PORT ssl;
        ssl_certificate $WORK/rsa.crt;
        ssl_certificate_key $WORK/rsa.key;
        location / { return 200 "served with a token key\n"; }
    }
}
CONF
} > "$WORK/nginx.conf"
nginx -p "$WORK" -c "$WORK/nginx.conf" -e "$WORK/error.log" -g 'daemon off;' &
NGINX_PID=$!
for port in "$EC_PORT" "$RSA_PORT"; do
    for _ in $(seq 100); do
        (exec 3<> "/dev/tcp/127.0.0.1/$port") 2> /dev/null && break
        kill -0 "$NGINX_PID" 2> /dev/null || { cat "$WORK/error.log"; echo "(nginx exited)"; exit 1; }
        sleep 0.1
    done
done

echo "== TLS 1.3 handshakes =="
# check <key> <port> <signature algorithm curl reports>
check()
{
    local before after status=0
    before="$(grep -c 'Calling C_SignInit' "$WORK/provider.log" || true)"
    # The client without the token's configuration: only nginx loads the module.
    OPENSSL_CONF=/dev/null curl -sS -v --max-time 30 --tlsv1.3 --cacert "$WORK/$1.crt" \
        --resolve "localhost:$2:127.0.0.1" "https://localhost:$2/" > "$WORK/$1.body" \
        2> "$WORK/$1.curl" || status=$?
    after="$(grep -c 'Calling C_SignInit' "$WORK/provider.log" || true)"
    grep -E 'SSL connection using|subject:' "$WORK/$1.curl" || true
    cat "$WORK/$1.body"
    if [ "$status" -ne 0 ] || ! grep -q "SSL connection using TLSv1.3 / .* / $3" "$WORK/$1.curl" ||
        ! grep -q 'served with a token key' "$WORK/$1.body"; then
        cat "$WORK/$1.curl" "$WORK/error.log"
        echo "(no TLS 1.3 handshake with the $1 key, curl status $status)"
        exit 1
    fi
    [ "$after" -gt "$before" ] || { echo "(the $1 handshake was not signed on the token)"; exit 1; }
    echo "  $1: TLS 1.3, the token signed ($((after - before)) C_SignInit)"
}
check ec "$EC_PORT" id-ecPublicKey
check rsa "$RSA_PORT" RSASSA-PSS
# A worker that died after its handshake, or a shutdown that fails, fails too.
kill -0 "$NGINX_PID" 2> /dev/null || { cat "$WORK/error.log"; echo "(nginx exited early)"; exit 1; }
kill "$NGINX_PID"
status=0
wait "$NGINX_PID" || status=$?
NGINX_PID=""
[ "$status" -eq 0 ] || { cat "$WORK/error.log"; echo "(nginx stopped with status $status)"; exit 1; }
if grep -E 'exited on signal|\[(alert|emerg|crit)\]' "$WORK/error.log"; then
    echo "(nginx logged a crash or a critical error)"
    exit 1
fi
echo "nginx: OK"
