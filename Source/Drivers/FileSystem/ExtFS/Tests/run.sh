#!/usr/bin/env bash
# run.sh -- build and run the ext2/3/4 driver harness on the build host.
#
#   ./Kernel/Source/Drivers/FileSystem/ExtFS/Tests/run.sh [FILTER]
#
# Compiles the real driver sources (everything but ExtFS_Module.c, whose
# extfs_plat_* glue extfs_test.c replaces with image files) with the
# kernel's warning flags plus ASan/UBSan, makes filesystems with e2fsprogs'
# mke2fs -- ext2, ext3 and ext4, 1/2/4 KiB blocks, every directory hash,
# with and without metadata_csum / 64bit / flex_bg / inline_data, whole
# disks, GPT (also on a 4Kn disk) and MBR with logical partitions -- and
#   * compares each volume, as the driver sees it, with the fixture tree it
#     was made from;
#   * runs the write workout, then checks the result three ways: the
#     driver's own model of it, e2fsck -fn (must be clean), and debugfs'
#     rdump of what was written compared with the driver's view;
#   * replays journals written by debugfs (committed, revoked, uncommitted
#     transactions) and compares with what e2fsck's replay makes of them;
#   * "crashes" with an unlinked file open, and checks the next mount
#     cleans up the orphan; fills a volume to ENOSPC; mounts read-only.
#
# FILTER runs only the cases whose name contains it. Needs e2fsprogs
# (Homebrew: brew install e2fsprogs; E2FSPROGS= points at its sbin).
set -euo pipefail
cd "$(dirname "$0")"

FILTER="${1:-}"
CC="${CC:-cc}"
E2="${E2FSPROGS:-}"
if [ -z "$E2" ]; then
    for d in /opt/homebrew/opt/e2fsprogs/sbin /usr/local/opt/e2fsprogs/sbin /sbin /usr/sbin; do
        [ -x "$d/mke2fs" ] && { E2="$d"; break; }
    done
fi
[ -x "$E2/mke2fs" ] || { echo "e2fsprogs not found (set E2FSPROGS=)" >&2; exit 2; }
MKE2FS="$E2/mke2fs"; E2FSCK="$E2/e2fsck"; DEBUGFS="$E2/debugfs"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/implusos-extfs-test.XXXXXX")"
[ -n "${KEEP:-}" ] || trap 'rm -rf "$WORK"' EXIT

# ---- build ----
SAN="${SANITIZE--fsanitize=address,undefined -fno-sanitize-recover=all}"
WARN="-Wall -Wextra -Wconversion -Wsign-conversion -Wshadow -Wtype-limits -Werror"
mkdir -p "$WORK/obj"
for src in ../ExtFS_*.c; do
    [ "$src" = "../ExtFS_Module.c" ] && continue
    $CC -std=c11 $WARN -O1 -g $SAN -I ../../../.. -I ../../../../include \
        -c "$src" -o "$WORK/obj/$(basename "$src" .c).o"
done
$CC -std=c11 -Wall -Wextra -Wshadow -Werror -O1 -g $SAN -I ../../../.. -I ../../../../include \
    -c extfs_test.c -o "$WORK/obj/extfs_test.o"
$CC $SAN "$WORK"/obj/*.o -o "$WORK/extfs_test"
T="$WORK/extfs_test"

# ---- fixture ----
FIX="$WORK/fixture"
mkdir -p "$FIX/etc/fonts" "$FIX/usr/lib/x86_64-linux-gnu" "$FIX/deep/a/b/c/d/e" \
         "$FIX/many" "$FIX/private"
printf '#!/bin/sh\necho hi\n' > "$FIX/hello.sh"; chmod 0755 "$FIX/hello.sh"
echo '<fontconfig/>' > "$FIX/etc/fonts/fonts.conf"
: > "$FIX/empty"
printf x > "$FIX/one"
for n in 60 1023 1024 1025 4095 4096 4097 65537; do head -c $n /dev/urandom > "$FIX/r$n"; done
head -c 1048576 /dev/urandom > "$FIX/usr/lib/x86_64-linux-gnu/libfoo.so.1"
head -c 20971520 /dev/urandom > "$FIX/big.bin"
# Data past 64 MiB: triple-indirect blocks on a 1 KiB ext2. Holes elsewhere.
python3 -I - "$FIX/sparse.bin" <<'EOF'
import os, sys
with open(sys.argv[1], "wb") as f:
    f.seek(5000); f.write(os.urandom(3000))
    f.seek(70 << 20); f.write(os.urandom(5000))
EOF
echo deep > "$FIX/deep/a/b/c/d/e/leaf.txt"
echo secret > "$FIX/private/key"; chmod 0600 "$FIX/private/key"; chmod 0750 "$FIX/private"
ln -s libfoo.so.1 "$FIX/usr/lib/x86_64-linux-gnu/libfoo.so"
ln -s "/$(printf 'very-long-target/%.0s' $(seq 1 12))end" "$FIX/slowlink"
ln -s nowhere "$FIX/dangling"
ln "$FIX/r60" "$FIX/hardlink"
long="$(printf 'n%.0s' $(seq 1 255))"; echo long > "$FIX/$long"
echo utf8 > "$FIX/日本語ファイル名.txt"
for i in $(seq 1 1500); do echo "$i" > "$FIX/many/entry-number-$i-of-the-many.txt"; done
touch -t 210001010000 "$FIX/one"      # past 2038: needs the extra time bits

# ---- helpers ----
PASS=0
note() { printf '  %-58s' "$1"; }
ok() { echo "ok"; PASS=$((PASS + 1)); }
die() { echo "FAILED"; echo "$*" >&2; exit 1; }
want() { [ -z "$FILTER" ] || [[ "$1" == *"$FILTER"* ]]; }

# same FILE1 OFF1 FILE2 OFF2 LEN: LEN bytes equal (macOS cmp -n is unreliable)
slice() { tail -c +$(($2 + 1)) "$1" | head -c "$3"; }
same() { cmp -s <(slice "$1" "$2" "$5") <(slice "$3" "$4" "$5"); }

fsck_clean() {   # IMAGE WHAT
    if ! "$E2FSCK" -fn "$1" > "$WORK/fsck.txt" 2>&1; then
        cat "$WORK/fsck.txt" >&2
        die "e2fsck found problems $2"
    fi
}

mkfs() {         # IMAGE SIZE LABEL [hash=ALG] MKE2FS-ARGS...
    local img="$1" size="$2" label="$3" hash=""; shift 3
    case "${1:-}" in hash=*) hash="${1#hash=}"; shift;; esac
    rm -f "$img"
    "$MKE2FS" -q -F -L "$label" -d "$FIX" "$@" "$img" "$size" > "$WORK/mkfs.txt" 2>&1 ||
        { cat "$WORK/mkfs.txt" >&2; die "mke2fs $*"; }
    # The default directory hash (mke2fs has no option for it); the
    # e2fsck -D below then indexes directories with it.
    [ -z "$hash" ] || "$E2/tune2fs" -E "hash_alg=$hash" "$img" > /dev/null 2>&1 ||
        die "tune2fs hash_alg=$hash"
    # Index every directory big enough for it, as e2fsck -D does on Linux.
    "$E2FSCK" -fyD "$img" > /dev/null 2>&1 || true
    fsck_clean "$img" "in the fresh image"
}

rdump_compare() { # IMAGE DISKSPEC VOLUME
    rm -rf "$WORK/rdump"; mkdir -p "$WORK/rdump"
    "$DEBUGFS" -R "rdump /work $WORK/rdump" "$1" > /dev/null 2>&1
    "$T" tree "$WORK/rdump/work" "$3/work" -- "$2" ||
        die "debugfs' view of /work differs from the driver's"
}

# Every case: a whole-disk image with the fixture, compared, worked out,
# checked by e2fsck and by debugfs.
fs_case() {      # NAME SIZE NMANY MKE2FS-ARGS...
    local name="$1" size="$2" nmany="$3"; shift 3
    want "$name" || return 0
    local img="$WORK/$name.img"
    note "$name: read the fixture"
    mkfs "$img" "$size" "$name" "$@"
    "$T" tree "$FIX" "$name" -- "$img" || die "tree differs"
    ok
    note "$name: write workout"
    "$T" workout "$name" "$nmany" -- "$img" || die "workout"
    fsck_clean "$img" "after the workout"
    rdump_compare "$img" "$img" "$name"
    ok
}

echo "ext2/3/4 driver harness ($WORK)"

# ---- whole-disk filesystems ----
fs_case ext2-1k        160M 3000 -t ext2 -b 1024
fs_case ext2-4k        160M 2000 -t ext2 -b 4096
fs_case ext2-legacy    160M 2000 hash=legacy -t ext2 -b 2048
fs_case ext3-1k-tea    160M 3000 hash=tea -t ext3 -b 1024
fs_case ext3-4k        160M 2000 -t ext3 -b 4096 -O ^dir_index
fs_case ext4-4k        160M 2000 -t ext4 -b 4096 -O metadata_csum,64bit,orphan_file
fs_case ext4-1k        160M 3000 hash=tea -t ext4 -b 1024 -O metadata_csum,64bit
fs_case ext4-nocsum    160M 2000 -t ext4 -b 4096 -O ^metadata_csum,^64bit,uninit_bg
fs_case ext4-noflex    160M 2000 -t ext4 -b 2048 -O ^flex_bg,^metadata_csum,^64bit
fs_case ext4-metabg    160M 2000 -t ext4 -b 1024 -O meta_bg,^resize_inode
fs_case ext4-largedir  160M 3000 -t ext4 -b 1024 -O large_dir
fs_case ext4-inline    160M 2000 -t ext4 -b 4096 -O inline_data
EXTFS_SMALL_INODES=1 fs_case ext4-ino128 160M 2000 -t ext4 -b 4096 -I 128 -O ^metadata_csum
fs_case ext4-64k       320M 3000 -t ext4 -b 65536
fs_case ext2-64k       320M 2000 -t ext2 -b 65536

# ---- features the driver reads but does not write ----
if want bigalloc; then
    note "bigalloc: mounted read-only, readable"
    img="$WORK/bigalloc.img"
    mkfs "$img" 160M bigalloc -t ext4 -O bigalloc -C 16384
    "$T" tree "$FIX" bigalloc -- "$img" || die "tree differs"
    "$T" readonly bigalloc -- "$img" || die "a change went through"
    fsck_clean "$img" "after mounting bigalloc"
    ok
fi
if want rodisk; then
    note "rodisk: a read-only disk mounts read-only"
    img="$WORK/rodisk.img"
    mkfs "$img" 160M rodisk -t ext4
    "$T" readonly rodisk -- "$img:ro" || die "a change went through"
    "$T" tree "$FIX" rodisk -- "$img:ro" || die "tree differs"
    ok
fi

# ---- partition tables ----
cut_part() {     # DISK OFFSET LENGTH OUT
    dd if="$1" of="$4" bs=1M skip=$(($2 >> 20)) count=$((($3 + 1048575) >> 20)) status=none
}

if want gpt4kn; then
    note "gpt4kn: GPT on a 4Kn disk, two volumes"
    mkfs "$WORK/p1.img" 160M gptA -t ext4 -b 4096
    mkfs "$WORK/p2.img" 160M gptB -t ext2 -b 4096
    python3 -I mkdisk.py "$WORK/gpt.img" --table gpt --sector 4096 \
        "$WORK/p1.img" "$WORK/p2.img" > "$WORK/parts.txt"
    "$T" list -- "$WORK/gpt.img@4096" | sort > "$WORK/list.txt"
    printf 'gptA rw\ngptB rw\n' | diff - "$WORK/list.txt" || die "volumes listed wrong"
    "$T" tree "$FIX" gptB -- "$WORK/gpt.img@4096" || die "tree differs"
    "$T" workout gptA 1000 -- "$WORK/gpt.img@4096" || die "workout"
    i=0
    while read -r off len; do
        i=$((i + 1))
        cut_part "$WORK/gpt.img" "$off" "$len" "$WORK/cut$i.img"
        fsck_clean "$WORK/cut$i.img" "in GPT partition $i"
    done < "$WORK/parts.txt"
    rdump_compare "$WORK/cut1.img" "$WORK/gpt.img@4096" gptA
    ok
fi

if want mbr; then
    note "mbr: primary + logical partitions, unlabeled names"
    mkfs "$WORK/m1.img" 64M mbrA -t ext2 -b 1024
    mkfs "$WORK/m2.img" 160M mbrB -t ext3
    "$MKE2FS" -q -F -t ext4 "$WORK/m3.img" 64M > /dev/null 2>&1    # no label
    python3 -I mkdisk.py "$WORK/mbr.img" --table mbr --logical \
        "$WORK/m1.img" "$WORK/m2.img" "$WORK/m3.img" > "$WORK/parts.txt"
    "$T" list -- "$WORK/mbr.img" | sort > "$WORK/list.txt"
    printf 'disk0p6 rw\nmbrA rw\nmbrB rw\n' | diff - "$WORK/list.txt" || die "volumes listed wrong"
    "$T" tree "$FIX" mbrB -- "$WORK/mbr.img" || die "tree differs"
    "$T" workout disk0p6 500 -- "$WORK/mbr.img" || die "workout"
    i=0
    while read -r off len; do
        i=$((i + 1))
        cut_part "$WORK/mbr.img" "$off" "$len" "$WORK/cut$i.img"
        fsck_clean "$WORK/cut$i.img" "in MBR partition $i"
    done < "$WORK/parts.txt"
    ok
fi

# ---- journal replay ----
journal_case() { # NAME BLOCKSIZE JO-FLAGS
    local name="$1" bs="$2" jo="$3"
    want "$name" || return 0
    note "$name: journal replay (commit, revoke, uncommitted)"
    local img="$WORK/$name.img"
    mkfs "$img" 160M "$name" -t ext4 -b "$bs"
    local blocks; blocks=($("$DEBUGFS" -R "blocks /r65537" "$img" 2>/dev/null))
    local a=${blocks[0]} b=${blocks[1]} c=${blocks[2]} d=${blocks[3]}
    head -c "$bs" /dev/zero | tr '\0' 'A' > "$WORK/ja"
    head -c "$bs" /dev/zero | tr '\0' 'B' >> "$WORK/ja"     # a then b
    head -c "$bs" /dev/zero | tr '\0' 'C' > "$WORK/jc"
    head -c "$bs" /dev/zero | tr '\0' 'D' > "$WORK/jd"
    # T1 writes a and b; T2 revokes b; T3 writes d; T4 writes c, uncommitted.
    # Expected: a=A, b unchanged, c unchanged, d=D.
    printf 'jo %s\njw -b %s,%s %s\njw -r %s\njw -b %s %s\njw -b %s -c %s\njc\n' \
        "$jo" "$a" "$b" "$WORK/ja" "$b" "$d" "$WORK/jd" "$c" "$WORK/jc" > "$WORK/jcmds"
    "$DEBUGFS" -w -f "$WORK/jcmds" "$img" > "$WORK/jout.txt" 2>&1
    grep -q needs_recovery <("$E2/dumpe2fs" -h "$img" 2>/dev/null) ||
        { cat "$WORK/jout.txt" >&2; die "debugfs left no journal to replay"; }
    cp "$img" "$WORK/$name-ref.img"
    "$E2FSCK" -fy "$WORK/$name-ref.img" > /dev/null 2>&1 || true   # e2fsck's replay
    "$T" cat "/mnt/$name/r65537" -- "$img" > "$WORK/ours.bin" || die "cat after replay"
    "$DEBUGFS" -R "cat /r65537" "$WORK/$name-ref.img" > "$WORK/ref.bin" 2>/dev/null
    cmp "$WORK/ours.bin" "$WORK/ref.bin" || die "replay differs from e2fsck's"
    local o="$WORK/ours.bin" f="$FIX/r65537"
    same "$o" 0 "$WORK/ja" 0 "$bs" || die "committed block not replayed"
    same "$o" "$bs" "$f" "$bs" "$bs" || die "revoked block was replayed"
    same "$o" $((2 * bs)) "$f" $((2 * bs)) "$bs" || die "uncommitted block was replayed"
    same "$o" $((3 * bs)) "$WORK/jd" 0 "$bs" || die "T3 not replayed"
    fsck_clean "$img" "after the driver's replay"
    "$T" workout "$name" 300 -- "$img" || die "workout after replay"
    fsck_clean "$img" "after writing to the replayed volume"
    ok
}
journal_case journal-1k 1024 ""      # journal v1 tags, no checksums
journal_case journal-4k 4096 "-c"    # csum v3 tags

# ---- crash with an open, unlinked file ----
if want orphan; then
    note "orphan: unlinked-while-open file freed at the next mount"
    img="$WORK/orphan.img"
    mkfs "$img" 160M orphan -t ext4 -O ^orphan_file
    "$T" orphan orphan -- "$img" || die "orphan"
    [ "$("$E2/dumpe2fs" -h "$img" 2>/dev/null | sed -n 's/^First orphan inode: *//p')" != "" ] ||
        die "no orphan list after the crash"
    "$T" list -- "$img" > /dev/null || die "remount"
    [ "$("$E2/dumpe2fs" -h "$img" 2>/dev/null | sed -n 's/^First orphan inode: *//p')" = "" ] ||
        die "orphan list still there after the remount"
    fsck_clean "$img" "after orphan cleanup"
    ok
fi

# ---- a bitmap whose checksum does not match ----
if want badbitmap; then
    note "badbitmap: a damaged group is left alone"
    img="$WORK/badbitmap.img"
    rm -f "$img"
    "$MKE2FS" -q -F -L badbitmap -t ext4 -b 4096 -O metadata_csum -d "$FIX" "$img" 160M > /dev/null 2>&1
    # The group /r65537's blocks are in: its bitmap is the damaged one.
    first=$("$DEBUGFS" -R "blocks /r65537" "$img" 2>/dev/null | awk '{print $1}')
    group=$((first / 32768))
    bb=$("$E2/dumpe2fs" "$img" 2>/dev/null | awk -v g="Group $group:" \
        'index($0, g) == 1 { f = 1 } f && /Block bitmap at/ { sub(/.*Block bitmap at /, ""); print $1 + 0; exit }')
    [ -n "$bb" ] || die "no block bitmap found"
    # Flip the bit of block 0 (in use: the superblock) -> "free", bad csum.
    python3 -I - "$img" $((bb * 4096)) <<'PYEOF'
import sys
with open(sys.argv[1], "r+b") as f:
    f.seek(int(sys.argv[2])); b = f.read(1); f.seek(int(sys.argv[2])); f.write(bytes([b[0] ^ 1]))
PYEOF
    dd if="$img" of="$WORK/bb-before" bs=4096 skip="$bb" count=1 status=none
    EXTFS_VERBOSE=1 "$T" workout badbitmap 100 -- "$img" 2> "$WORK/bb.log" > /dev/null ||
        { cat "$WORK/bb.log" >&2; die "writing next to a damaged group"; }
    grep -q "block bitmap checksum mismatch" "$WORK/bb.log" || die "the mismatch was not noticed"
    # Deleting a file whose blocks are in the damaged group still works:
    # they stay allocated (leaked) instead of failing the unlink.
    "$T" rm /mnt/badbitmap/r65537 -- "$img" || die "unlink of a file in a damaged group"
    ! "$T" cat /mnt/badbitmap/r65537 -- "$img" > /dev/null 2>&1 || die "the file is still there"
    dd if="$img" of="$WORK/bb-after" bs=4096 skip="$bb" count=1 status=none
    cmp -s "$WORK/bb-before" "$WORK/bb-after" || die "the damaged bitmap was rewritten"
    "$E2FSCK" -fy "$img" > "$WORK/bbfsck.txt" 2>&1 || true
    grep -qi "multiply-claimed" "$WORK/bbfsck.txt" && { cat "$WORK/bbfsck.txt" >&2; die "blocks cross-linked"; }
    fsck_clean "$img" "after e2fsck repaired the bitmap"
    ok
fi

# ---- full volume ----
if want fill; then
    note "fill: ENOSPC, then free half"
    img="$WORK/fill.img"
    rm -f "$img"
    "$MKE2FS" -q -F -L fill -t ext4 -b 1024 "$img" 24M > /dev/null 2>&1
    "$T" fill fill -- "$img" > /dev/null || die "fill"
    fsck_clean "$img" "after filling the volume"
    ok
fi

echo "ext2/3/4 driver harness: $PASS checks passed"
