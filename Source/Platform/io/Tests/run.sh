#!/usr/bin/env bash

set -euo pipefail
cd "$(dirname "$0")"

CC="${CC:-cc}"
OUT="${OUT:-/tmp/implusos-block-cache-test}"

$CC -std=c11 -Wall -Wextra -Wconversion -Wsign-conversion -Wshadow -O1 -g \
    -I stub -I .. \
    block_cache_test.c ../Block_Cache.c -o "$OUT"

"$OUT"
