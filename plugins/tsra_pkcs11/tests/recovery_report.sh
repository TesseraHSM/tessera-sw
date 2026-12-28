#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# Runs the fault cases that tests/RECOVERY.md names and writes one run's
# results as a markdown table (scenario, case, verdict, duration, where it
# runs) under the commit, the date and the device. Every case the catalogue
# names must exist in the test binary, so a renamed case fails the run
# instead of dropping its row; --check does only that, without a device.
# A failed or missing case fails the run after the table is written. A
# skipped case does not: a case skips only where it cannot make its fault
# (as root, which ignores a directory's mode), and its row says so.
#
# Usage: recovery_report.sh <gtest binary> <out.md>
#        recovery_report.sh --check <gtest binary>
#
# The run needs what the functional suite needs: TSRA_PKCS11_MODULE, and the
# simulator, server_bin and provisioning inputs that tests/start_sock_server.sh
# sets (TSRA_DDI_ARGS, TSRA_TEST_ARGS, TSRA_PKCS11_ID, TSRA_PKCS11_OBK_PATH,
# TSRA_PKCS11_RESILIENCY_DIR).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CATALOGUE="$HERE/RECOVERY.md"
USAGE="usage: recovery_report.sh <gtest binary> <out.md> | --check <gtest binary>"

check_only=0
if [ "${1:-}" = "--check" ]; then
    check_only=1
    shift
fi
BIN="${1:?$USAGE}"
OUT=""
if [ "$check_only" = 0 ]; then
    OUT="${2:?$USAGE}"
fi
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "== reading $CATALOGUE =="
# One line per case: scenario, case and where, tab-separated, in catalogue
# order. A Cases or Where bullet may continue on lines indented by two.
awk '
    function flush() {
        if ((scenario != "") && (bullet ~ /^- Cases:/)) {
            cases[scenario] = bullet
        } else if ((scenario != "") && (bullet ~ /^- Where:/)) {
            where[scenario] = substr(bullet, 10)
            sub(/\.$/, "", where[scenario])
        }
        bullet = ""
    }
    /^### R-/ { flush(); scenario = substr($0, 5); order[n++] = scenario; next }
    /^#/ { flush(); scenario = ""; next }
    /^- / { flush(); bullet = $0; next }
    /^  / { if (bullet != "") { bullet = bullet " " substr($0, 3) } next }
    { flush() }
    END {
        flush()
        for (i = 0; i < n; i++) {
            s = order[i]
            if (!(s in where)) {
                print "ERROR\t" s " has no Where line"
            }
            rest = cases[s]
            named = 0
            while (match(rest, /`[^`]*`/)) {
                name = substr(rest, RSTART + 1, RLENGTH - 2)
                rest = substr(rest, RSTART + RLENGTH)
                if (name !~ /^[a-z0-9_]+\.[a-z0-9_]+$/) {
                    print "ERROR\t" s " names `" name "`, not one full case name"
                } else {
                    print s "\t" name "\t" where[s]
                    named++
                }
            }
            if (named == 0) {
                print "ERROR\t" s " has no Cases line that names a case"
            }
        }
    }
' "$CATALOGUE" > "$WORK/cases.tsv"
if grep -q '^ERROR' "$WORK/cases.tsv"; then
    sed -n 's/^ERROR\t/   /p' "$WORK/cases.tsv"
    echo "(the catalogue is malformed)"
    exit 1
fi
[ -s "$WORK/cases.tsv" ] || { echo "(no cases found in the catalogue)"; exit 1; }

echo "== checking that the binary has every case =="
"$BIN" --gtest_list_tests > "$WORK/list.txt" || { echo "(listing the cases failed)"; exit 1; }
awk '/^[^ ]/ { suite = $1 } /^  / { print suite $1 }' "$WORK/list.txt" > "$WORK/names.txt"
missing=0
while IFS=$'\t' read -r _ name _; do
    if ! grep -qxF "$name" "$WORK/names.txt"; then
        echo "   $name is in the catalogue, not in the binary"
        missing=1
    fi
done < "$WORK/cases.tsv"
[ "$missing" = 0 ] || { echo "(the catalogue names cases the binary does not have)"; exit 1; }
echo "   $(wc -l < "$WORK/cases.tsv") cases, all present"
if [ "$check_only" = 1 ]; then
    exit 0
fi

echo "== running the cases =="
filter="$(cut -f 2 "$WORK/cases.tsv" | paste -sd ':')"
rc=0
"$BIN" --gtest_filter="$filter" --gtest_output="json:$WORK/run.json" || rc=$?
[ -s "$WORK/run.json" ] || { echo "(the run wrote no results)"; exit 1; }
# Case, verdict and duration, tab-separated.
python3 -I - "$WORK/run.json" > "$WORK/results.tsv" <<'EOF'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as f:
    run = json.load(f)
for suite in run["testsuites"]:
    for case in suite["testsuite"]:
        if case.get("failures"):
            verdict = "failed"
        elif case.get("result") == "SKIPPED":
            verdict = "skipped"
        else:
            verdict = "passed"
        print(f"{suite['name']}.{case['name']}\t{verdict}\t{case['time']}")
EOF

echo "== writing $OUT =="
commit="$(git -C "$HERE" rev-parse --short HEAD 2> /dev/null)" || commit="unknown"
if [ "${TSRA_PKCS11_HW:-0}" = 1 ]; then
    device="hardware"
else
    server="$(sed -n 's/.*server_bin=\([^;]*\).*/\1/p' <<< "${TSRA_TEST_ARGS:-}")"
    device="the simulator ${server:-(no server_bin in TSRA_TEST_ARGS)}"
fi
{
    echo "# Recovery report"
    echo
    echo "Commit $commit, $(date -u '+%Y-%m-%d %H:%M') UTC, on $device."
    echo "Module: ${TSRA_PKCS11_MODULE:-the default of the test binary}."
    echo "Scenarios: plugins/tsra_pkcs11/tests/RECOVERY.md."
    echo
    echo "| Scenario | Case | Verdict | Duration | Simulator / hardware |"
    echo "|---|---|---|---|---|"
    while IFS=$'\t' read -r scenario name where; do
        verdict="not run"
        duration="-"
        while IFS=$'\t' read -r ran result took; do
            if [ "$ran" = "$name" ]; then
                verdict="$result"
                duration="$took"
            fi
        done < "$WORK/results.tsv"
        if [ "$verdict" = "not run" ] || [ "$verdict" = "failed" ]; then
            rc=1
        fi
        echo "| $scenario | \`$name\` | $verdict | $duration | $where |"
    done < "$WORK/cases.tsv"
} > "$OUT"
echo "   $(grep -c '| passed |' "$OUT") passed, $(grep -c '| skipped |' "$OUT") skipped"
[ "$rc" = 0 ] || { echo "(a case failed or did not run: see $OUT)"; exit 1; }
