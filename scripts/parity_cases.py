"""Write tests/parity.json: tokens and scores of 300 real CVEs, for the browser scorer to match."""

import json
import random
from dataclasses import asdict
from pathlib import Path

from thaghra import records
from thaghra.features import tokens
from thaghra.model import Model

ROOT = Path(__file__).resolve().parent.parent

if __name__ == "__main__":
    model = Model.load(ROOT / "model" / "thaghra.json.gz")
    rows = [
        r for r in records.read(ROOT / "data" / "records.jsonl.gz") if r.published >= "2024-01-01"
    ]
    picked = random.Random(11).sample(rows, 300)  # noqa: S311 (a fixed sample, not a secret)
    cases = [{"record": asdict(r), "tokens": list(tokens(r)), "raw": round(model.raw(r), 6),
              "probability": model.probability(r)} for r in picked]  # fmt: skip
    (ROOT / "tests" / "parity.json").write_text(json.dumps(cases, ensure_ascii=False) + "\n")
    print(len(cases), sum(any(ord(c) > 127 for c in r.text) for r in picked), "with non-ASCII text")
