#!/usr/bin/env bash

set -euo pipefail
cd "$(dirname "$0")"

CC="${CC:-cc}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/implusos-fat32-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
TOOL="${FAT_IMAGE_TOOL:-../../../../../../Tools/fat_image.py}"
[ -f "$TOOL" ] || { echo "fat_image.py not found at $TOOL (set FAT_IMAGE_TOOL)" >&2; exit 2; }

FIX="$WORK/tree"
mkdir -p "$FIX/bin" "$FIX/etc/fonts" "$FIX/usr/lib" "$FIX/Mixed" "$FIX/many" "$FIX/EFI/BOOT"
printf '#!/bin/sh\n' > "$FIX/bin/sh"
echo '<fontconfig/>' > "$FIX/etc/fonts/fonts.conf"
head -c 300000 /dev/urandom > "$FIX/usr/lib/libglx.so"
echo readme > "$FIX/Mixed/ReadMe.TXT"
echo upper > "$FIX/UPPER.TXT"
head -c 8388608 /dev/urandom > "$FIX/big.bin"
for i in $(seq 1 300); do echo "$i" > "$FIX/many/file-$i.txt"; done
echo loader > "$FIX/EFI/BOOT/BOOTX64.EFI"

python3 -I "$TOOL" build --free-mb 64 "$FIX" "$WORK/disk.img" > /dev/null

$CC -std=c11 -Wall -Wextra -Wshadow -Wno-unused-function -Wno-c23-extensions -O1 -g \
    -I stub -I ../../../.. -I ../../../../include \
    fat32_test.c ../FAT32_Main.c -o "$WORK/fat32_test"

"$WORK/fat32_test" "$WORK/disk.img" "$FIX" 2048

python3 -I "$TOOL" verify "$WORK/disk.img" > /dev/null
if command -v fsck.fat > /dev/null 2>&1; then

    sectors=$(( $(wc -c < "$WORK/disk.img") / 512 - 4096 ))
    dd if="$WORK/disk.img" of="$WORK/part.img" bs=512 skip=2048 count="$sectors" status=none
    fsck.fat -n "$WORK/part.img" > "$WORK/fsck.txt" 2>&1 || {
        cat "$WORK/fsck.txt" >&2
        echo "fsck.fat found problems after the driver's writes" >&2
        exit 1
    }
fi
echo "FAT32 image checks passed"
