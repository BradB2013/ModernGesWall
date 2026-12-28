#!/usr/bin/env python3
"""Writes the .syso files that give the programs their icons (Go links them in).
Usage: python3 scripts/make-icons.py   (from the repository root)"""
import struct

def images(path):
    data = open(path, "rb").read()
    out = []
    for i in range(struct.unpack_from("<H", data, 4)[0]):
        entry = data[6 + 16 * i:22 + 16 * i]
        size, offset = struct.unpack_from("<II", entry, 8)
        out.append((entry[:8], data[offset:offset + size]))
    return out

def syso(icons, target):
    """icons: list of (group id, .ico path)."""
    blobs, groups, number = {}, {}, 1
    for group, path in icons:
        items = images(path)
        directory = struct.pack("<HHH", 0, 1, len(items))
        for head, blob in items:
            directory += head + struct.pack("<IH", len(blob), number)
            blobs[number] = blob
            number += 1
        groups[group] = directory
    types = [(3, blobs), (14, groups)]  # RT_ICON, RT_GROUP_ICON

    def table(count):
        return struct.pack("<IIHHHH", 0, 0, 0, 0, 0, count)

    # layout: root, one table per type, one per name, data entries, data
    leaves = [(t, n, items[n]) for t, items in types for n in sorted(items)]
    at = 16 + 8 * len(types)
    type_at = {}
    for t, items in types:
        type_at[t] = at
        at += 16 + 8 * len(items)
    name_at = {}
    for t, n, _ in leaves:
        name_at[t, n] = at
        at += 24
    entry_at = {}
    for t, n, _ in leaves:
        entry_at[t, n] = at
        at += 16
    data_at = {}
    for t, n, blob in leaves:
        at = (at + 7) & ~7
        data_at[t, n] = at
        at += len(blob)

    section = bytearray((at + 7) & ~7)
    def put(offset, value):
        section[offset:offset + len(value)] = value
    put(0, table(len(types)) + b"".join(struct.pack("<II", t, 0x80000000 | type_at[t]) for t, _ in types))
    for t, items in types:
        put(type_at[t], table(len(items)) +
            b"".join(struct.pack("<II", n, 0x80000000 | name_at[t, n]) for n in sorted(items)))
    relocations = []
    for t, n, blob in leaves:
        put(name_at[t, n], table(1) + struct.pack("<II", 0x409, entry_at[t, n]))
        put(entry_at[t, n], struct.pack("<IIII", data_at[t, n], len(blob), 0, 0))
        put(data_at[t, n], blob)
        relocations.append(entry_at[t, n])

    start = 20 + 40
    relocs = b"".join(struct.pack("<IIH", r, 0, 3) for r in relocations)  # ADDR32NB to symbol 0
    header = struct.pack("<HHIIIHH", 0x8664, 1, 0, start + len(section) + len(relocs), 1, 0, 0)
    sec = struct.pack("<8sIIIIIIHHI", b".rsrc", 0, 0, len(section), start, start + len(section), 0,
                      len(relocations), 0, 0x40000040)
    symbol = struct.pack("<8sIhHBB", b".rsrc", 0, 1, 0, 3, 0)
    open(target, "wb").write(header + sec + bytes(section) + relocs + symbol + struct.pack("<I", 4))

on, off = "app/tray/assets/app.ico", "app/tray/assets/off.ico"
syso([(1, on), (2, off)], "app/tray/rsrc_windows_amd64.syso")
syso([(1, on)], "app/setup/rsrc_windows_amd64.syso")
