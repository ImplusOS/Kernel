#!/usr/bin/env python3
"""mkdisk.py -- put filesystem images into a partitioned disk image.

    mkdisk.py OUT --table gpt|mbr [--sector 512|4096] [--logical] FS.img ...

GPT: one partition per image, 1 MiB aligned, primary and backup tables with
valid CRCs. MBR: primary partitions; with --logical the second and later
images become logical partitions in an extended partition (an EBR chain).
LBAs are in units of --sector, as on a disk with that logical sector size.

Prints "<byte offset> <byte length>" per partition, in order, so the test can
cut each one out again for e2fsck.
"""
import argparse
import os
import struct
import uuid
import zlib

ALIGN = 1 << 20
LINUX_FS = uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4")


def round_up(x, a):
    return (x + a - 1) // a * a


def write_at(f, offset, data):
    f.seek(offset)
    f.write(data)


def mbr_entry(ptype, lba, count):
    return struct.pack("<B3sB3sII", 0, b"\0\0\0", ptype, b"\0\0\0", lba, count)


def build_gpt(out, ss, images):
    entries_bytes = 128 * 128
    entry_lbas = entries_bytes // ss
    parts = []
    pos = ALIGN
    for img in images:
        size = round_up(os.path.getsize(img), ss)
        parts.append((pos, size, img))
        pos = round_up(pos + size, ALIGN)
    total = pos + ALIGN
    lbas = total // ss
    with open(out, "wb") as f:
        f.truncate(total)
        table = bytearray(entries_bytes)
        for i, (off, size, img) in enumerate(parts):
            first = off // ss
            last = (off + size) // ss - 1
            name = ("part%d" % (i + 1)).encode("utf-16-le")
            struct.pack_into("<16s16sQQQ72s", table, i * 128, LINUX_FS.bytes_le,
                             uuid.uuid4().bytes_le, first, last, 0, name)
            with open(img, "rb") as src:
                write_at(f, off, src.read())
        table_crc = zlib.crc32(table) & 0xFFFFFFFF
        disk_guid = uuid.uuid4().bytes_le

        def header(my_lba, alt_lba, entries_lba):
            h = bytearray(struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0,
                                      my_lba, alt_lba, 2 + entry_lbas,
                                      lbas - 2 - entry_lbas, disk_guid, entries_lba,
                                      128, 128, table_crc))
            struct.pack_into("<I", h, 16, zlib.crc32(h) & 0xFFFFFFFF)
            return bytes(h) + bytes(ss - len(h))

        write_at(f, 1 * ss, header(1, lbas - 1, 2))
        write_at(f, 2 * ss, table)
        write_at(f, (lbas - 1 - entry_lbas) * ss, table)
        write_at(f, (lbas - 1) * ss, header(lbas - 1, 1, lbas - 1 - entry_lbas))
        mbr = bytearray(512)
        mbr[446:462] = mbr_entry(0xEE, 1, min(lbas - 1, 0xFFFFFFFF))
        mbr[510:512] = b"\x55\xAA"
        write_at(f, 0, mbr)
    return [(off, os.path.getsize(img)) for off, _, img in parts]


def build_mbr(out, ss, images, logical):
    parts = []
    pos = ALIGN
    primaries = images if not logical else images[:1]
    logicals = [] if not logical else images[1:]
    for img in primaries:
        size = round_up(os.path.getsize(img), ss)
        parts.append(("p", pos, size, img))
        pos = round_up(pos + size, ALIGN)
    ext_start = pos
    for img in logicals:
        pos += ALIGN    # room for the EBR in front of each logical partition
        size = round_up(os.path.getsize(img), ss)
        parts.append(("l", pos, size, img))
        pos = round_up(pos + size, ALIGN)
    total = pos + ALIGN
    with open(out, "wb") as f:
        f.truncate(total)
        mbr = bytearray(512)
        slot = 0
        for kind, off, size, img in parts:
            with open(img, "rb") as src:
                write_at(f, off, src.read())
            if kind == "p":
                mbr[446 + 16 * slot:462 + 16 * slot] = mbr_entry(0x83, off // ss, size // ss)
                slot += 1
        if logicals:
            mbr[446 + 16 * slot:462 + 16 * slot] = mbr_entry(
                0x05, ext_start // ss, (total - ext_start) // ss)
            logical_parts = [p for p in parts if p[0] == "l"]
            for i, (_, off, size, _) in enumerate(logical_parts):
                ebr_off = off - ALIGN
                ebr = bytearray(512)
                ebr[446:462] = mbr_entry(0x83, (off - ebr_off) // ss, size // ss)
                if i + 1 < len(logical_parts):
                    nxt = logical_parts[i + 1][1] - ALIGN
                    nsize = logical_parts[i + 1][2] + ALIGN
                    ebr[462:478] = mbr_entry(0x05, (nxt - ext_start) // ss, nsize // ss)
                ebr[510:512] = b"\x55\xAA"
                write_at(f, ebr_off, ebr)
        mbr[510:512] = b"\x55\xAA"
        write_at(f, 0, mbr)
    return [(off, os.path.getsize(img)) for _, off, _, img in parts]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--table", choices=["gpt", "mbr"], required=True)
    ap.add_argument("--sector", type=int, default=512, choices=[512, 4096])
    ap.add_argument("--logical", action="store_true")
    ap.add_argument("images", nargs="+")
    a = ap.parse_args()
    if a.table == "gpt":
        parts = build_gpt(a.out, a.sector, a.images)
    else:
        parts = build_mbr(a.out, a.sector, a.images, a.logical)
    for off, size in parts:
        print(off, size)


if __name__ == "__main__":
    main()
