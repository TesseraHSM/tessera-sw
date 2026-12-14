#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# pkcs11-provider's own test suite against the module, with the provider the
# distribution ships in front of it: the suite's release tarball at the
# package's version, pinned by hash and run as released, its test programs
# built with meson, and setup.sh in place of the suite's own token setup.
# Every test in include-list.txt must pass; offlist.md gives the reason for
# each test of the suite that is not listed, and the run fails when a test of
# the suite is in neither.
#
#   run.sh <module.so> [work-dir]
#
# work-dir (default: $RUNNER_TEMP or $TMPDIR or /tmp, plus
# tsra-pkcs11-provider) keeps the downloaded tarball; everything else is made
# afresh. The module takes its device settings from the environment
# (TSRA_DDI_ARGS, TSRA_PKCS11_ID, TSRA_PKCS11_OBK_PATH); the script gives it a
# fresh file store. Needs the Ubuntu 26.04 packages pkcs11-provider, openssl,
# libssl-dev, meson, ninja-build, opensc, expect and a C compiler.
# PKCS11_PROVIDER overrides the provider (pkcs11.so in OpenSSL's module
# directory), TSRA_PKCS11_IMPORT the import tool (the one the CMake build puts
# next to the module), TSRA_PKCS11_TEST_PIN the simulator PIN 1234.
set -euo pipefail
# The suite's logs hold the PIN and the work dir keys: owner-only files.
umask 077

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MOD="${1:?usage: $0 <module.so> [work-dir]}"
WORK="${2:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/tsra-pkcs11-provider}"
PIN="${TSRA_PKCS11_TEST_PIN:-1234}"
PROV="${PKCS11_PROVIDER:-$(openssl version -m | sed -E 's/^MODULESDIR: "(.*)"$/\1/')/pkcs11.so}"
# The release of the provider package; its tag v1.2.0 is commit c7a5c8b6.
VERSION=1.2.0
TARBALL="pkcs11-provider-$VERSION.tar.xz"
URL="https://github.com/latchset/pkcs11-provider/releases/download/v$VERSION/$TARBALL"
SHA256=36a2f13859f3e2a9c74d1d4064f8d406689b0201e25968aba952010ed73bfec2

fail()
{
    echo "pkcs11-provider suite: $*" >&2
    exit 1
}

[ -f "$MOD" ] || fail "module not found: $MOD"
[ -f "$PROV" ] || fail "no provider at $PROV"
MOD="$(cd "$(dirname "$MOD")" && pwd)/$(basename "$MOD")"
IMPORT="${TSRA_PKCS11_IMPORT:-$(dirname "$MOD")/tsra_pkcs11_import}"
[ -x "$IMPORT" ] || fail "no import tool at $IMPORT (cargo build -p tsra_pkcs11 builds it)"
mkdir -p "$WORK"
# The default lies in a shared temporary directory: use the work directory
# only if it is ours and not a link, then keep it to ourselves.
{ [ ! -L "$WORK" ] && [ -O "$WORK" ]; } || fail "$WORK is a link or another user's directory"
chmod 700 "$WORK"
WORK="$(cd "$WORK" && pwd)"

echo "== the suite at $VERSION =="
if ! echo "$SHA256  $WORK/$TARBALL" | sha256sum -c --status > /dev/null 2>&1; then
    curl -fsSL --retry 3 -o "$WORK/$TARBALL" "$URL" || fail "cannot download $URL"
    echo "$SHA256  $WORK/$TARBALL" | sha256sum -c --status ||
        fail "$TARBALL does not match its pinned SHA-256"
fi
SRC="$WORK/pkcs11-provider-$VERSION"
rm -rf "$SRC" "$WORK/build" "$WORK/store"
tar -xJf "$WORK/$TARBALL" -C "$WORK" || fail "cannot unpack $TARBALL"

echo "== its test programs =="
meson setup "$WORK/build" "$SRC" > "$WORK/meson.log" 2>&1 ||
    { tail -n 30 "$WORK/meson.log"; fail "meson setup failed (see $WORK/meson.log)"; }
mapfile -t PROGRAMS < <(sed -n "/^test_programs = {/,/^}/s/^  '\([a-z0-9_-]*\)'.*/\1/p" \
    "$SRC/tests/meson.build")
[ "${#PROGRAMS[@]}" -gt 0 ] || fail "no test programs in $SRC/tests/meson.build"
meson compile -C "$WORK/build" "${PROGRAMS[@]}" >> "$WORK/meson.log" 2>&1 ||
    { tail -n 30 "$WORK/meson.log"; fail "meson compile failed (see $WORK/meson.log)"; }

# Every test of the suite is listed or has its reason in offlist.md.
mapfile -t SUITE < <(sed -n "/^tests = {/,/^}/s/^  '\([a-z0-9_]*\)'.*/\1/p" "$SRC/tests/meson.build")
[ "${#SUITE[@]}" -gt 0 ] || fail "no tests in $SRC/tests/meson.build"
mapfile -t LISTED < <(sed -e 's/\r$//' -e 's/[[:space:]]*$//' "$HERE/include-list.txt" |
    grep -v -E '^[[:space:]]*(#|$)')
for test in "${SUITE[@]}"; do
    listed=0
    for entry in "${LISTED[@]}"; do
        [ "${entry%%-*}" = "$test" ] && listed=1
    done
    off=0
    grep -q "^- \`$test\`" "$HERE/offlist.md" && off=1
    [ $((listed + off)) -eq 1 ] ||
        fail "$test must be either in include-list.txt or in offlist.md"
done

echo "== token objects (setup.sh) =="
export TSRA_PKCS11_PERSIST=1
export TSRA_PKCS11_STORE_DIR="$WORK/store" # not pre-created: the module creates it
"$HERE/setup.sh" "$MOD" "$IMPORT" "$PROV" "$SRC/tests" "$WORK/build/tests" \
    > "$WORK/setup.log" 2>&1 || { cat "$WORK/setup.log"; fail "setup.sh failed"; }
tail -n 1 "$WORK/setup.log"
(
    # shellcheck disable=SC1091 # written by setup.sh
    source "$WORK/build/tests/tsra/testvars"
    openssl list -providers
) > "$WORK/providers.txt" 2>&1 || { cat "$WORK/providers.txt"; fail "the provider does not load"; }
grep -q "version: $VERSION" "$WORK/providers.txt" ||
    { cat "$WORK/providers.txt"; fail "the provider is not version $VERSION, the suite's"; }

echo "== the listed tests =="
failed=0
for entry in "${LISTED[@]}"; do
    start="$(date +%s)"
    status=0
    # The suite's longest deadline (its TLS test's); timeout also ends the
    # servers a test starts, as they share its process group.
    TEST_PATH="$SRC/tests" TESTBLDDIR="$WORK/build/tests" timeout -k 5 60 \
        "$SRC/tests/test-wrapper" "$entry.t" > "$WORK/$entry.log" 2>&1 || status=$?
    seconds=$(($(date +%s) - start))
    if [ "$status" -eq 0 ]; then
        echo "  PASS $entry (${seconds}s)"
    else
        # 77 is the suite's skip: a listed test must run. 124 is the deadline.
        echo "  FAIL $entry (exit $status, ${seconds}s)"
        # The suite prints the PIN (its PIN cache test) and URIs with the PIN
        # percent-encoded in pin-value: the job log gets both masked.
        sed -E 's/(pin-value=)[^;&?"[:space:]]*/\1(PIN)/g' "$WORK/$entry.log" |
            while IFS= read -r line; do
                printf '    %s\n' "${line//"$PIN"/(PIN)}"
            done
        failed=$((failed + 1))
    fi
done
[ "$failed" -eq 0 ] || fail "$failed of ${#LISTED[@]} listed tests failed"
echo "pkcs11-provider suite: all ${#LISTED[@]} listed tests passed"
