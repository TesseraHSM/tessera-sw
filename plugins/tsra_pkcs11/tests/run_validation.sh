#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# Runs the checks that the README's Testing map marks local, in one go, on
# the simulator. Builds the module unless TSRA_PKCS11_MODULE names one, and
# starts a simulator with start_sock_server.sh unless TSRA_DDI_ARGS names one
# (sock=<endpoint>); a caller that names one also names that simulator's
# recovery directory in TSRA_PKCS11_RESILIENCY_DIR. Needs OpenSC pkcs11-tool
# on PATH, gcc, CMake, and python3 3.12 or later with access to PyPI for
# pkcs11-check.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLUGIN="$(cd "$HERE/.." && pwd)"
REPO="$(cd "$PLUGIN/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
command -v pkcs11-tool > /dev/null || { echo "(OpenSC pkcs11-tool is not on PATH)"; exit 1; }
# The memory store, unless a step asks for the file store: an environment
# value wins over a persist = 1 in a TSRA_PKCS11_CONF file.
export TSRA_PKCS11_PERSIST=0

echo "== unit harnesses (no device): UBSan, then ASan =="
"$HERE/build_units.sh" "$WORK/units-ubsan"
SANITIZE=asan "$HERE/build_units.sh" "$WORK/units-asan"

echo; echo "== the module and the simulator (ddi_sock_server) =="
HSMMOD="${TSRA_PKCS11_MODULE:-}"
if [ -z "$HSMMOD" ]; then
    # From the repo, whose rust-toolchain.toml picks the toolchain, into the
    # target directory read below; the cargo run that CMake starts must not
    # inherit CARGO_TARGET_DIR.
    (cd "$REPO" && env -u CARGO_TARGET_DIR cargo build --target-dir "$REPO/target" -p tsra_pkcs11)
    HSMMOD="$REPO/target/debug/tsra_pkcs11.so"
fi
# The module reaches the simulator over the DDI socket transport; it never
# links one. The functional suite's fresh-HSM cases start their own from
# server_bin.
if ! [[ "${TSRA_DDI_ARGS:-}" =~ (^|;)[[:space:]]*sock[[:space:]]*= ]]; then
    server_env="$("$HERE/start_sock_server.sh" "$REPO/target")"
    eval "$server_env"
    # The simulator's log, owner backup key and recovery directory share one
    # directory, which goes with the simulator.
    sim_dir="$(dirname "$TSRA_PKCS11_RESILIENCY_DIR")"
    trap 'kill "$TSRA_SOCK_SERVER_PID" 2>/dev/null || true; rm -rf "$sim_dir" "$WORK"' EXIT
fi
NAME=run_validation
# shellcheck source=SCRIPTDIR/lib.sh
source "$HERE/lib.sh"
# ctest and the gates load it from other directories.
HSMMOD="$(module_path "$HSMMOD")"
echo "   module $HSMMOD"
echo "   TSRA_DDI_ARGS=$TSRA_DDI_ARGS"
echo "   TSRA_PKCS11_RESILIENCY_DIR=$TSRA_PKCS11_RESILIENCY_DIR"

echo; echo "== pkcs11-tool: the README's commands =="
"$HERE/pkcs11_tool.sh" "$HSMMOD" || { echo "   (pkcs11-tool check failed)"; exit 1; }

echo; echo "== the key import tool (tools/tsra_pkcs11_import.c) =="
"$HERE/import_tool_test.sh" "$HSMMOD" || { echo "   (import tool test failed)"; exit 1; }

echo; echo "== functional suite (integration-tests/cpp) =="
# googletest and Wycheproof are fetched by CMake. Cache only their SOURCE
# between runs and let every build tree compile privately: a shared build
# directory breaks as soon as one of the trees using it goes away. CMake
# skips URL_HASH for a source handed to it, so the cache is keyed by the
# FetchContent declarations: a new pin is fetched and checked again. Old
# pins stay in the cache until it is removed.
pins="$(sed -n '/^FetchContent_Declare(/,/^)/p' "$PLUGIN/integration-tests/cpp/CMakeLists.txt" \
    | sha256sum | cut -d ' ' -f 1)"
deps="${XDG_CACHE_HOME:-$HOME/.cache}/tsra-pkcs11-cpp-deps/$pins"
src_arg=()
for dep in googletest wycheproof; do
    if [ -d "$deps/$dep-src" ]; then
        src_arg+=("-DFETCHCONTENT_SOURCE_DIR_${dep^^}=$deps/$dep-src")
    fi
done
cmake -S "$PLUGIN/integration-tests/cpp" -B "$WORK/cpp-tests" \
    -DCMAKE_BUILD_TYPE=Release "${src_arg[@]}" > "$WORK/cmake.log" 2>&1 \
    || { tail -n 20 "$WORK/cmake.log"; echo "   (cmake configure failed)"; exit 1; }
# Seed the cache from the first run's downloads.
for dep in googletest wycheproof; do
    if [ ! -d "$deps/$dep-src" ] && [ -d "$WORK/cpp-tests/_deps/$dep-src" ]; then
        mkdir -p "$deps"
        cp -r "$WORK/cpp-tests/_deps/$dep-src" "$deps/$dep-src" || {
            echo "   (could not cache $dep; the next run fetches it again)"
            rm -rf "$deps/$dep-src"
        }
    fi
done
cmake --build "$WORK/cpp-tests" --parallel > "$WORK/cmake-build.log" 2>&1 \
    || { tail -n 30 "$WORK/cmake-build.log"; echo "   (cmake build failed)"; exit 1; }
"$HERE/recovery_report.sh" --check "$WORK/cpp-tests/tsra_pkcs11_cpp_tests" \
    || { echo "   (the recovery catalogue names a missing case)"; exit 1; }
TSRA_PKCS11_MODULE="$HSMMOD" ctest --test-dir "$WORK/cpp-tests" --output-on-failure \
    --no-tests=error -LE slow || { echo "   (functional suite failed)"; exit 1; }

echo; echo "== functional suite on the file store (TSRA_PKCS11_PERSIST=1) =="
# Not pre-created: the module must create the store directory owner-only.
store="$WORK/pkcs11-store"
TSRA_PKCS11_PERSIST=1 TSRA_PKCS11_STORE_DIR="$store" TSRA_PKCS11_MODULE="$HSMMOD" \
    ctest --test-dir "$WORK/cpp-tests" --output-on-failure --no-tests=error -LE slow \
    || { echo "   (functional suite on the file store failed)"; exit 1; }
mode="$(stat -c %a "$store")"
[ "$mode" = 700 ] || { echo "   (store directory mode is $mode, not 700)"; exit 1; }
echo "   store directory created with mode $mode"

echo; echo "== pkcs11-check, the per-PR part =="
# Installs the pinned tool into target/ on first use (needs python3 3.12
# and PyPI), like the workflow's per-PR step.
"$HERE/pkcs11-check/run.sh" --pr "$HSMMOD" "$REPO/target/pkcs11-check" \
    || { echo "   (pkcs11-check gate failed)"; exit 1; }

echo; echo "All validation steps completed."
