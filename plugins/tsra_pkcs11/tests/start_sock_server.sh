#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# Builds and starts the simulator (ddi_sock_server) for the checks that load
# the product module, which never links a simulator of its own. The server
# runs in the background, on an ephemeral loopback port, until it is stopped.
# TSRA_DDI_ARGS selects the SDK connection; TSRA_TEST_ARGS names the server
# binary for fresh-HSM tests. With them come explicit provisioning inputs
# generated for this private simulator and a fresh TSRA_PKCS11_RESILIENCY_DIR:
# each simulator is a device of its own, and two devices sharing one directory
# would restore each other's material. A second simulator gets a second
# directory. The files live in a new directory under the target directory.
#
# In a GitHub Actions step the variables go to $GITHUB_ENV. Elsewhere the
# script prints them as export lines, with the server's PID in
# TSRA_SOCK_SERVER_PID to stop it:
#
#   eval "$(plugins/tsra_pkcs11/tests/start_sock_server.sh target)"
#
# Usage: start_sock_server.sh <cargo target dir>
set -euo pipefail

TARGET_DIR="${1:?usage: start_sock_server.sh <cargo target dir>}"
mkdir -p "$TARGET_DIR"
TARGET_DIR="$(cd "$TARGET_DIR" && pwd)"
# From the repo, whose rust-toolchain.toml picks the toolchain.
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."

# emit <name> <value>: one variable for what runs after this script.
emit()
{
    if [ -n "${GITHUB_ENV:-}" ]; then
        echo "$1=$2" >> "$GITHUB_ENV"
    else
        printf 'export %s=%q\n' "$1" "$2"
    fi
}

cargo build --target-dir "$TARGET_DIR" -p ddi_sock_server >&2
server="$TARGET_DIR/debug/ddi_sock_server"
dir="$(mktemp -d "$TARGET_DIR/ddi_sock_server.XXXXXX")"
nohup "$server" tcp://127.0.0.1:0 > "$dir/server.log" 2>&1 &
pid=$!

endpoint=""
for _ in $(seq 600); do
    endpoint="$(sed -n 's/.*listening on \(tcp:\/\/[^;]*\);.*/\1/p' "$dir/server.log")"
    [ -n "$endpoint" ] && break
    sleep 0.1
done
[ -n "$endpoint" ] || { cat "$dir/server.log" >&2; echo "ddi_sock_server did not start" >&2; exit 1; }

echo "ddi_sock_server listening on $endpoint" >&2
emit TSRA_DDI_ARGS "transport=sock;sock=$endpoint"
emit TSRA_TEST_ARGS "transport=sock;sock=$endpoint;server_bin=$server"
(umask 077; head -c 48 /dev/urandom > "$dir/owner-backup-key.bin")
emit TSRA_PKCS11_ID 01010101010101010101010101010101
emit TSRA_PKCS11_OBK_PATH "$dir/owner-backup-key.bin"
mkdir -m 700 "$dir/resiliency"
emit TSRA_PKCS11_RESILIENCY_DIR "$dir/resiliency"
emit TSRA_SOCK_SERVER_PID "$pid"
