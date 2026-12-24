#!/usr/bin/env python3
"""The call sites that held the most memory at the heap's peak, from a dhat file (the router built
with the feature `alloc-trace`; testkit `attack --trace-dir`).

    python3 scripts/dhat_top.py dhat-heap.json [N]

Per site: bytes and blocks live at the peak (t-gmax), at the end, and allocated in all; then its
frames, the allocator's own left out.
"""

import json
import sys

SKIP = ("dhat::", "alloc::", "core::", "std::", "<alloc::", "<core::", "<std::", "__rust", "[root]", "hashbrown::raw")


def frames(ftbl, fs, n=10):
    out = []
    for i in fs:
        f = ftbl[i]
        # "0x…: function (file:line)"
        text = f.split(": ", 1)[1] if ": " in f else f
        if text.startswith(SKIP):
            continue
        out.append(text)
        if len(out) == n:
            break
    return out


def main():
    data = json.load(open(sys.argv[1]))
    top = int(sys.argv[2]) if len(sys.argv) > 2 else 20
    pps = data["pps"]
    ftbl = data["ftbl"]
    unit = data.get("tu", "µs")
    total = sum(p["gb"] for p in pps)
    print(f"peak (t-gmax) at {data.get('tg', 0) / 1e6:.1f} s: {total / 1048576:.1f} MiB in {sum(p['gbk'] for p in pps)} blocks, "
          f"{len(pps)} call sites; end at {data.get('te', 0) / 1e6:.1f} s ({unit})")
    for p in sorted(pps, key=lambda p: p["gb"], reverse=True)[:top]:
        print(f"\n{p['gb'] / 1024:10.1f} KiB in {p['gbk']:7} blocks at the peak ({100 * p['gb'] / max(total, 1):.1f} %), "
              f"{p['eb'] / 1024:.1f} KiB at the end, {p['tb'] / 1048576:.1f} MiB in {p['tbk']} allocated in all")
        for f in frames(ftbl, p["fs"]):
            print(f"    {f}")


if __name__ == "__main__":
    main()
