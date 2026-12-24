"""Tokens a linear model can weigh: words and word pairs of the description, and the facts beside it.

Written without dependencies so that the scorer in score.py, the CLI and the MCP server compute
exactly the tokens the model was trained on.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from itertools import pairwise

from .records import Record

_WORD = re.compile(r"[a-z][a-z0-9_+#.-]*[a-z0-9]|[a-z]")
_VERSION = re.compile(r"\b\d+(?:\.\d+)+\w*\b")
# Words that say nothing about the flaw but would let the model learn a CVE's year or numbering.
_DROP = frozenset("""a an and are as at be by can could for from has have in is it its may of on or
that the this to was were which with via when where through prior before after versions version
cve""".split())  # noqa: SIM905  # fmt: skip
SHORT = {"attackVector": "av", "attackComplexity": "ac", "privilegesRequired": "pr",
         "userInteraction": "ui", "scope": "s", "confidentialityImpact": "c",
         "integrityImpact": "i", "availabilityImpact": "a"}  # fmt: skip


def words(text: str) -> list[str]:
    text = _VERSION.sub(" ", text.lower())
    return [w for w in _WORD.findall(text) if w not in _DROP and not w[0].isdigit()]


def tokens(r: Record) -> Iterator[str]:
    w = words(r.text)
    seen: set[str] = set()
    for t in (*w, *(f"{a} {b}" for a, b in pairwise(w))):
        if t not in seen:
            seen.add(t)
            yield t
    for cwe in r.cwes or ["none"]:
        yield f"=cwe:{cwe}"
    if r.vendor:
        yield f"=vendor:{r.vendor}"
        if r.product:
            yield f"=product:{r.vendor}/{r.product}"
    yield f"=cna:{r.cna}"
    yield f"=score_from:{r.score_from or 'none'}"
    if r.score is not None:
        yield f"=score:{int(r.score)}"
        if r.score >= 9:
            yield "=critical"
    for key, value in r.vector.items():
        yield f"={SHORT.get(key, key)}:{value.lower()}"
