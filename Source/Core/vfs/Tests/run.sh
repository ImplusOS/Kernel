#!/usr/bin/env bash

set -euo pipefail
cd "$(dirname "$0")"

CC="${CC:-cc}"
OUT="${OUT:-${TMPDIR:-/tmp}/implusos-tmpfs-test}"

$CC -std=c11 -Wall -Wextra -Wconversion -Wsign-conversion -Wshadow -O1 -g \
    -I stub -I ../../.. -I ../../../include \
    tmpfs_test.c ../TmpFS.c -o "$OUT"

"$OUT"
