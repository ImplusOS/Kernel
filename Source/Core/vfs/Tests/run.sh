#!/usr/bin/env bash
# run.sh -- build and run the tmpfs harness on the build host.
#
#   ./Kernel/Source/Core/vfs/Tests/run.sh
#
# Compiles the real TmpFS.c (no copy, no #ifdef TEST) against the minimal
# kernel stand-ins in stub/, which come first on the include path so they
# shadow the real headers. Same warning flags the kernel builds with.
set -euo pipefail
cd "$(dirname "$0")"

CC="${CC:-cc}"
OUT="${OUT:-${TMPDIR:-/tmp}/implusos-tmpfs-test}"

$CC -std=c11 -Wall -Wextra -Wconversion -Wsign-conversion -Wshadow -O1 -g \
    -I stub -I ../../.. -I ../../../include \
    tmpfs_test.c ../TmpFS.c -o "$OUT"

"$OUT"
