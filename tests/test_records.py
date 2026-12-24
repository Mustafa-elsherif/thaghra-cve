import gzip
import json
import lzma

from thaghra.records import Record, parse, read, read_feed, write

ITEM = {
    "id": "CVE-2024-0001",
    "sourceIdentifier": "psirt@example.com",
    "published": "2024-01-02T10:00:00.000",
    "vulnStatus": "Analyzed",
    "descriptions": [{"lang": "es", "value": "uno"}, {"lang": "en", "value": "A  stack overflow\nin X."}],
    "affected": [{"affectedData": [{"vendor": "Example Corp", "product": "Router 9"}]}],
    "metrics": {
        "cvssMetricV31": [
            {"source": "nvd@nist.gov", "type": "Primary",
             "cvssData": {"baseScore": 9.8, "attackVector": "NETWORK", "privilegesRequired": "NONE"}},
            {"source": "psirt@example.com", "type": "Secondary",
             "cvssData": {"baseScore": 7.5, "attackVector": "ADJACENT_NETWORK", "privilegesRequired": "LOW"}},
        ],
        "ssvcV203": [{"ssvcData": {"options": [{"exploitation": "active"}]}}],
    },
    "weaknesses": [{"description": [{"value": "CWE-121"}, {"value": "NVD-CWE-Other"}]}],
    "references": [{"url": "https://example.com/exploit", "tags": ["Exploit"]}],
}  # fmt: skip


def test_the_cna_score_and_vendor_win_and_later_fields_are_dropped():
    r = parse(ITEM)
    assert r == Record(
        id="CVE-2024-0001", published="2024-01-02", cna="psirt@example.com",
        text="A stack overflow in X.", cwes=["CWE-121"], vendor="example corp",
        product="router 9", score=7.5, score_from="cna",
        vector={"attackVector": "ADJACENT_NETWORK", "privilegesRequired": "LOW"},
    )  # fmt: skip
    assert "exploit" not in json.dumps(r.vector).lower()


def test_nvd_score_and_cpe_vendor_are_the_fallback():
    item = {**ITEM, "affected": [], "configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:o:example_corp:router_os:9:*:*:*:*:*:*:*"}]}]}]}  # fmt: skip
    item["metrics"] = {"cvssMetricV31": [ITEM["metrics"]["cvssMetricV31"][0]]}
    r = parse(item)
    assert (r.vendor, r.product, r.score, r.score_from) == ("example corp", "router os", 9.8, "nvd")


def test_rejected_and_empty_records_are_skipped():
    assert parse({**ITEM, "vulnStatus": "Rejected"}) is None
    assert parse({**ITEM, "descriptions": [{"lang": "en", "value": "** REJECT ** gone"}]}) is None


def test_a_feed_streams_and_round_trips(tmp_path):
    feed = tmp_path / "CVE-2024.json.xz"
    with lzma.open(feed, "wt") as f:
        json.dump(
            {"cve_items": [ITEM, {**ITEM, "id": "CVE-2024-0002", "vulnStatus": "Rejected"}]}, f
        )
    rows = list(read_feed(feed))
    assert [r.id for r in rows] == ["CVE-2024-0001"]
    target = tmp_path / "records.jsonl.gz"
    assert write(rows, target) == 1
    assert list(read(target)) == rows
    with gzip.open(target, "rt") as f:
        assert json.loads(f.readline())["score"] == 7.5


def test_a_score_added_later_by_another_party_is_not_the_cnas():
    cisa = "134c704f-9b21-4f2e-91b3-4a467353bcc0"
    later = {
        "source": cisa,
        "type": "Secondary",
        "cvssData": {"baseScore": 9.8, "attackVector": "NETWORK"},
    }
    item = {**ITEM, "metrics": {"cvssMetricV31": [later]}}
    r = parse(item)
    assert r.score is None and r.score_from == ""
