#!/usr/bin/env python3
"""Cache every function's decompilation from the Ghidra HTTP bridge.

One file per function under .cache/, named by address, so the generator can be
re-run without paying for the decompiler again.
"""
import sys, pathlib, urllib.request, urllib.parse, concurrent.futures

ROOT = pathlib.Path(__file__).resolve().parents[1]
CACHE = ROOT / ".cache"
FUNCS = ROOT.parent / "extracted" / "symbols" / "functions.txt"
URL = "http://127.0.0.1:8089/decompile_function?"


def entries():
    out = []
    for line in FUNCS.read_text().splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and len(parts[0]) == 8:
            try:
                out.append((int(parts[0], 16), parts[1]))
            except ValueError:
                pass
    return out


def fetch(item):
    addr, name = item
    dst = CACHE / ("%08x.c" % addr)
    if dst.exists() and dst.stat().st_size:
        return name, "cached"
    q = urllib.parse.urlencode({"address": "0x%x" % addr, "timeout": 120})
    try:
        text = urllib.request.urlopen(URL + q, timeout=180).read().decode("utf-8", "replace")
    except Exception as exc:                     # noqa: BLE001
        return name, "FAIL %s" % exc
    dst.write_text(text)
    return name, "%d bytes" % len(text)


def main():
    CACHE.mkdir(exist_ok=True)
    items = entries()
    print("%d functions" % len(items))
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        for name, how in ex.map(fetch, items):
            done += 1
            if how.startswith("FAIL"):
                print("  %-36s %s" % (name, how))
            if done % 50 == 0:
                print("  %d/%d" % (done, len(items)), flush=True)
    print("done")


if __name__ == "__main__":
    main()
