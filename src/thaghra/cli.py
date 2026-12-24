"""thaghra score | rank | serve-mcp

thaghra score --text "Unauthenticated command injection in the web UI" --cwe CWE-78 --score 9.8
thaghra rank feed.json --top 20        # an NVD API 2.0 answer or a yearly feed file
thaghra serve-mcp                      # the same scorer as MCP tools, over stdin and stdout
"""

from __future__ import annotations

import argparse
import json
import sys
from importlib import resources
from pathlib import Path

from .model import Model
from .records import CVSS3, Record, parse

VECTOR = {"AV": ("attackVector", {"N": "NETWORK", "A": "ADJACENT_NETWORK", "L": "LOCAL", "P": "PHYSICAL"}),
          "AC": ("attackComplexity", {"L": "LOW", "H": "HIGH"}),
          "PR": ("privilegesRequired", {"N": "NONE", "L": "LOW", "H": "HIGH"}),
          "UI": ("userInteraction", {"N": "NONE", "R": "REQUIRED"}),
          "S": ("scope", {"U": "UNCHANGED", "C": "CHANGED"}),
          "C": ("confidentialityImpact", {"N": "NONE", "L": "LOW", "H": "HIGH"}),
          "I": ("integrityImpact", {"N": "NONE", "L": "LOW", "H": "HIGH"}),
          "A": ("availabilityImpact", {"N": "NONE", "L": "LOW", "H": "HIGH"})}  # fmt: skip
MAX_TEXT = 20_000


def model() -> Model:
    with resources.as_file(resources.files("thaghra") / "thaghra.json.gz") as path:
        if path.exists():
            return Model.load(path)
    return Model.load(Path(__file__).resolve().parents[2] / "model" / "thaghra.json.gz")


def vector(text: str) -> dict[str, str]:
    """CVSS:3.1/AV:N/AC:L/... into the field names the records use; unknown parts are refused."""
    found = {}
    for part in text.removeprefix("CVSS:3.1/").removeprefix("CVSS:3.0/").split("/"):
        key, _, value = part.partition(":")
        if key not in VECTOR or value not in VECTOR[key][1]:
            raise ValueError(f"not a CVSS 3 vector part: {part!r}")
        found[VECTOR[key][0]] = VECTOR[key][1][value]
    assert set(found) <= set(CVSS3)
    return found


def record(text: str, cwe: str = "", vendor: str = "", product: str = "", cna: str = "",
           score: float | None = None, cvss: str = "") -> Record:  # fmt: skip
    if not text.strip() or len(text) > MAX_TEXT:
        raise ValueError(f"the description must have 1 to {MAX_TEXT:,} characters")
    if score is not None and not 0 <= score <= 10:
        raise ValueError("a CVSS score is between 0 and 10")
    cwes = [c.strip().upper() for c in cwe.split(",") if c.strip()]
    if any(not c.startswith("CWE-") or not c[4:].isdigit() for c in cwes):
        raise ValueError("weaknesses look like CWE-78")
    return Record(id="CVE-NEW", published="", cna=cna.strip().lower(), text=" ".join(text.split()),
                  cwes=cwes, vendor=vendor.strip().lower(), product=product.strip().lower(),
                  score=score, score_from="cna" if score is not None else "",
                  vector=vector(cvss) if cvss else {})  # fmt: skip


def band(m: Model, r: Record) -> str:
    """Where this CVE would have ranked among 2024's, by raw score so that ties do not blur it."""
    raw = m.raw(r)
    for name, cut in m.meta.get("bands_2024", {}).items():
        if raw >= cut:
            return name
    return "below the top 10%"


def verdict(m: Model, r: Record) -> dict:
    return {"id": r.id, "probability": round(m.probability(r), 4), "rank_in_2024": band(m, r),
            "score": round(m.raw(r), 3),
            "reasons": [t for t, _ in m.reasons(r)]}  # fmt: skip


def items(path: Path) -> list[dict]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    rows = payload.get("vulnerabilities") or payload.get("cve_items") or []
    return [row.get("cve", row) for row in rows]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="thaghra", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("score", help="score one description")
    s.add_argument("--text", required=True)
    s.add_argument("--cwe", default="")
    s.add_argument("--vendor", default="")
    s.add_argument("--product", default="")
    s.add_argument("--cna", default="")
    s.add_argument("--score", type=float)
    s.add_argument("--cvss", default="", help="a CVSS 3 vector, such as AV:N/AC:L/PR:N/UI:N")
    r = sub.add_parser("rank", help="rank the CVEs in a JSON file")
    r.add_argument("file", type=Path)
    r.add_argument("--top", type=int, default=20)
    r.add_argument("--json", action="store_true")
    sub.add_parser("serve-mcp", help="answer MCP requests on stdin")
    args = parser.parse_args(argv)
    m = model()
    try:
        if args.command == "score":
            rec = record(
                args.text, args.cwe, args.vendor, args.product, args.cna, args.score, args.cvss
            )
            print(json.dumps(verdict(m, rec), indent=1))
        elif args.command == "rank":
            rows = [x for x in map(parse, items(args.file)) if x is not None]
            ranked = sorted((verdict(m, x) for x in rows), key=lambda v: -v["score"])
            ranked = ranked[: max(args.top, 0)]
            if args.json:
                print(json.dumps(ranked, indent=1))
            for v in [] if args.json else ranked:
                print(f"{v['probability']:7.2%}  {v['id']:<18} {v['rank_in_2024']:<18} "
                      f"{', '.join(v['reasons'][:3])}")  # fmt: skip
        else:
            from .mcp import serve

            serve(m, sys.stdin, sys.stdout)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"thaghra: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
