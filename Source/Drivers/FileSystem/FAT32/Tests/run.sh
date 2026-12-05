#!/usr/bin/env bash
# run.sh -- build and run the FAT32 driver harness on the build host.
#
#   ./Kernel/Source/Drivers/FileSystem/FAT32/Tests/run.sh
#
# Builds a fixture tree, turns it into a GPT + FAT32 disk image with the
# superproject's Tools/fat_image.py (mtools underneath, exactly like the boot
# images), then compiles the real FAT32_Main.c (no copy, no #ifdef TEST)
# against the stand-ins in stub/ -- first on the include path, so they shadow
# the real headers -- and runs fat32_test.c against the image. Afterwards the
# image, which the driver has written to, is checked again with
# `fat_image.py verify` and, when dosfstools is installed, `fsck.fat -n`.
#
# Needs mtools and python3. FAT_IMAGE_TOOL= points at fat_image.py when the
# kernel tree is not inside the ImplusOS superproject.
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

# -Wno-unused-function: the fs_module_ops_t shims are built only with
# IMPLUS_DRIVER_MODULE, so their helpers are unused here. -Wno-c23-extensions:
# clang flags a declaration after a label that gcc (the kernel's compiler)
# accepts.
$CC -std=c11 -Wall -Wextra -Wshadow -Wno-unused-function -Wno-c23-extensions -O1 -g \
    -I stub -I ../../../.. -I ../../../../include \
    fat32_test.c ../FAT32_Main.c -o "$WORK/fat32_test"

"$WORK/fat32_test" "$WORK/disk.img" "$FIX" 2048

python3 -I "$TOOL" verify "$WORK/disk.img" > /dev/null
if command -v fsck.fat > /dev/null 2>&1; then
    # The partition: sector 2048 up to the backup GPT's 1 MiB tail.
    sectors=$(( $(wc -c < "$WORK/disk.img") / 512 - 4096 ))
    dd if="$WORK/disk.img" of="$WORK/part.img" bs=512 skip=2048 count="$sectors" status=none
    fsck.fat -n "$WORK/part.img" > "$WORK/fsck.txt" 2>&1 || {
        cat "$WORK/fsck.txt" >&2
        echo "fsck.fat found problems after the driver's writes" >&2
        exit 1
    }
fi
echo "FAT32 image checks passed"
