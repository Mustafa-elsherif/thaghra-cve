"""Download the pinned sources and write data/records.jsonl.gz, one row per CVE."""

from __future__ import annotations

import itertools
import time
from pathlib import Path

from thaghra import records, source

ROOT = Path(__file__).resolve().parent.parent

if __name__ == "__main__":
    started = time.perf_counter()
    files = source.fetch(ROOT / "data" / "raw")
    feeds = [f for f in files if f.name.startswith("CVE-")]
    rows = itertools.chain.from_iterable(records.read_feed(f) for f in feeds)
    n = records.write(rows, ROOT / "data" / "records.jsonl.gz")
    print(f"{n:,} records in {time.perf_counter() - started:.0f} s")
