#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# Line coverage of the module's sources (src/*.c), from gcc's gcov, as a
# markdown table: one row per file and the total. The module must have been
# built with --coverage in CFLAGS and LDFLAGS (cargo hands both to its CMake
# build), and the tests whose coverage it shows must have run against it.
#
#   coverage_report.sh <cargo target dir>
set -euo pipefail

TARGET_DIR="${1:?usage: coverage_report.sh <cargo target dir>}"
# Absolute, because gcov runs from a work directory of its own.
TARGET_DIR="$(cd "$TARGET_DIR" && pwd)"
mapfile -t OBJ < <(find "$TARGET_DIR" -type d -path '*/CMakeFiles/tsra_pkcs11.dir/src')
if [ "${#OBJ[@]}" -ne 1 ]; then
    echo "coverage_report: ${#OBJ[@]} builds of the module in $TARGET_DIR, not one" >&2
    exit 1
fi
if ! compgen -G "${OBJ[0]}/*.gcda" > /dev/null; then
    echo "coverage_report: no coverage data in ${OBJ[0]}: no test ran against the module" >&2
    exit 1
fi
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# -n: the summary only, no .gcov files. Headers get rows of their own; only
# the module's .c files are counted.
(cd "$WORK" && gcov -n -o "${OBJ[0]}" "${OBJ[0]}"/*.gcno) > "$WORK/gcov.txt"
echo "## Line coverage of plugins/tsra_pkcs11/src"
echo
echo "| File | Lines | Covered |"
echo "|---|---:|---:|"
awk '
    /^File / { file = $2; gsub(/\047/, "", file) }
    /^Lines executed:/ && file ~ /\/plugins\/tsra_pkcs11\/src\/[^\/]*\.c$/ {
        split($2, p, /[:%]/)
        n = $4; hit = int(p[2] * n / 100 + 0.5)
        sub(/.*\//, "", file)
        printf "| %s | %d | %.1f%% |\n", file, n, p[2]
        total += n; covered += hit; file = ""
    }
    END {
        if (total == 0) { exit 1 }
        printf "| total | %d | %.1f%% |\n", total, 100 * covered / total
    }
' "$WORK/gcov.txt"
