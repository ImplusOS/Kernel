#!/usr/bin/env bash

set -euo pipefail
cd "$(dirname "$0")"

CC="${CC:-cc}"
OUT="${OUT:-/tmp/implusos-pty-test}"

$CC -std=c11 -Wall -Wextra -Wconversion -Wsign-conversion -Wshadow -O1 -g \
    -I stub -I .. \
    pty_test.c ../Pty.c -o "$OUT"

"$OUT"
