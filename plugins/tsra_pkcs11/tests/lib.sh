# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
# shellcheck shell=bash
#
# The rules every test script that loads the module shares. A script sets
# NAME, the prefix of its error messages, and sources this file from the
# tree:
#
#   NAME="p11test gate"
#   # shellcheck source=SCRIPTDIR/../lib.sh
#   source "$HERE/../lib.sh"
#
# Sourcing stops the script unless TSRA_PKCS11_RESILIENCY_DIR is set, and
# sets PIN to TSRA_PKCS11_TEST_PIN, by default the simulator PIN 1234.

# fail <message>: print the message to stderr and exit 1.
fail()
{
    echo "$NAME: $*" >&2
    exit 1
}

# The module's recovery directory belongs to the device under test; the
# simulator scripts set it, and the default under /var/lib is never a test's.
: "${TSRA_PKCS11_RESILIENCY_DIR:?set TSRA_PKCS11_RESILIENCY_DIR to the recovery directory of the device under test}"
# shellcheck disable=SC2034 # used by the scripts that source this file
PIN="${TSRA_PKCS11_TEST_PIN:-1234}"

# module_path <module.so>: its absolute path, as the tools load it from other
# directories; fails when the file does not exist.
module_path()
{
    [ -f "$1" ] || fail "module not found: $1"
    echo "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
}

# own_work_dir <dir>: creates the directory and prints its absolute path. The
# defaults lie in a shared temporary directory: use it only if it is ours and
# not a link, then keep it to ourselves.
own_work_dir()
{
    mkdir -p "$1"
    { [ ! -L "$1" ] && [ -O "$1" ]; } || fail "$1 is a link or another user's directory"
    chmod 700 "$1"
    (cd "$1" && pwd)
}
