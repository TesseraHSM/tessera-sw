#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# OpenSC pkcs11-tool against the module, judged by the tool's exit status and
# its output (grep): the pkcs11-tool commands the README gives users behave
# as its Deviations section says.
#
#   pkcs11_tool.sh <module.so>
#
# On the device the environment names, an AES key with --sensitive --private
# and an EC key pair with --usage-sign are generated; an EC key pair without a
# usage and a plaintext AES key written with --write-object are refused with
# CKR_TEMPLATE_INCONSISTENT.
#
# The keys go to a fresh file store. TSRA_PKCS11_TEST_PIN overrides the
# simulator PIN 1234. TSRA_PKCS11_RESILIENCY_DIR, the device's recovery
# directory, must be set.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MOD="${1:?usage: $0 <module.so>}"
NAME=pkcs11_tool
# shellcheck source=SCRIPTDIR/lib.sh
source "$HERE/lib.sh"
MOD="$(module_path "$MOD")"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

export TSRA_PKCS11_PERSIST=1
export TSRA_PKCS11_STORE_DIR="$WORK/store" # not pre-created: the module creates it

# p11 <log> <args...>: pkcs11-tool, logged in, its output in WORK/<log> and
# shown; the tool's exit status is the function's.
p11()
{
    local log="$WORK/$1" status=0
    shift
    pkcs11-tool --module "$MOD" --login --pin "$PIN" "$@" > "$log" 2>&1 || status=$?
    cat "$log"
    return "$status"
}

# --sensitive and --private are required: the module refuses non-sensitive
# HSM keys and public token keys.
echo "== AES key: --keygen --sensitive --private =="
p11 aes.log --keygen --key-type aes:32 --sensitive --private --label tool-aes ||
    fail "the AES key was not generated"

# A private EC key signs or derives, never both: a named usage works, the
# tool's default (both) is refused.
echo "== EC key pair: --keypairgen --usage-sign, and without a usage =="
p11 ec.log --keypairgen --key-type EC:prime256v1 --usage-sign --label tool-ec ||
    fail "the EC key pair was not generated"
if p11 ec-both.log --keypairgen --key-type EC:prime256v1 --label tool-ec-both ||
    ! grep -q CKR_TEMPLATE_INCONSISTENT "$WORK/ec-both.log"; then
    fail "an EC key pair that signs and derives was not refused"
fi

# Keys enter the token only by generation, unwrap and derivation.
echo "== plaintext key import: --write-object --type secrkey =="
head -c 32 /dev/urandom > "$WORK/aes.key"
if p11 import.log --write-object "$WORK/aes.key" --type secrkey --key-type AES:32 \
    --label tool-import || grep -q 'Created secret key' "$WORK/import.log" ||
    ! grep -q CKR_TEMPLATE_INCONSISTENT "$WORK/import.log"; then
    fail "a plaintext key import was not refused"
fi

echo "pkcs11_tool: OK"
