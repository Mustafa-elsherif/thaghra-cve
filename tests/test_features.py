from thaghra.features import tokens, words
from thaghra.records import Record

R = Record(id="CVE-2024-1", published="2024-01-01", cna="psirt@x.com",
           text="Remote code execution in Example Router 2.4.1 via crafted HTTP requests.",
           cwes=["CWE-78"], vendor="example", product="router", score=9.8, score_from="cna",
           vector={"attackVector": "NETWORK", "privilegesRequired": "NONE"})  # fmt: skip


def test_words_drop_versions_and_filler():
    assert words("Versions 2.4.1 and 3.0 of the Router allow RCE.") == ["router", "allow", "rce"]


def test_tokens_hold_words_pairs_and_facts_once_each():
    t = list(tokens(R))
    assert len(t) == len(set(t))
    for expected in ("remote", "code execution", "crafted http", "=cwe:CWE-78", "=vendor:example",
                     "=product:example/router", "=cna:psirt@x.com", "=score:9", "=critical",
                     "=av:network", "=pr:none", "=score_from:cna"):  # fmt: skip
        assert expected in t


def test_missing_facts_are_tokens_too():
    bare = Record(id="CVE-2024-2", published="2024-01-01", cna="", text="Something.")
    t = list(tokens(bare))
    assert "=cwe:none" in t and "=score_from:none" in t
    assert not any(x.startswith("=score:") for x in t)
