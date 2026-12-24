from datetime import date

from thaghra.data import examples, period_of
from thaghra.kev import Listing
from thaghra.records import Record


def rec(i, published):
    return Record(id=f"CVE-{i}", published=published, cna="", text="x")


def test_periods_follow_publication_dates():
    assert [period_of(d) for d in ("2019-05-01", "2023-01-01", "2024-12-31", "2026-12-23")] == [
        "fit", "calibrate", "test", "recent"]  # fmt: skip


def test_labels_carry_the_days_until_cisa_listed_them():
    k = {"CVE-1": Listing(date(2024, 3, 11), True, "v", "p")}
    split = examples([rec(1, "2024-03-01"), rec(2, "2024-03-02")], k)
    first, second = split["test"]
    assert (first.exploited, first.days_to_listing) == (True, 10)
    assert (second.exploited, second.days_to_listing) == (False, None)
