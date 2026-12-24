# Evaluation

Raw numbers: [`results.json`](results.json). Run `python scripts/evaluate.py` to repeat them.

## The question

On the day a CVE is published, how likely is it to be exploited in the wild? The label is whether the CVE is in CISA's Known Exploited Vulnerabilities catalogue at the pinned commit. Features are only those a record has on day one: the description, the weakness, the vendor and product, the CNA and the CNA's own CVSS vector. References, CISA's later scores and its SSVC decisions are left out, because they accumulate after attacks.

## The split

| Part | CVEs published | Used for |
|---|---|---|
| Fitting | before 2023 | the weights (113,693 CVEs, 837 exploited) |
| Calibration | 2023 | the penalty strength and the probability table (28,531 CVEs) |
| Test | 2024 | this report, run once (39,937 CVEs, 165 exploited) |
| Recent | 2025 to 24 December 2026 | a check whose labels are still filling in (172,941 CVEs, 492 exploited) |

The model was chosen on 2023 before the test year was scored. The text-only model below did better on the test year, but switching to it after seeing that would turn the test into a second validation set, so it is reported and not shipped.

## 2024

| Model | Average precision | ROC AUC | Exploited in top 1% | In top 5% | Exploited among first 100 |
|---|---|---|---|---|---|
| Thaghra | 0.072 | 0.84 | 15.8% | 41.2% | 15 |
| CVSS base score | 0.030 | 0.80 | 4.9% | 29.1% | 5 |
| Vendor's past exploit rate | 0.030 | 0.76 | 9.7% | 33.9% | 5 |
| Text only | 0.075 | 0.83 | 21.2% | 43.0% | 17 |
| Facts only (CWE, CVSS, vendor, CNA) | 0.045 | 0.88 | 15.8% | 50.9% | 8 |
| Without vendor, product and CNA | 0.070 | 0.83 | 15.2% | 37.6% | 14 |

95% bootstrap intervals for Thaghra: average precision 0.040 to 0.111; share found in the top 1% 10.7% to 21.5%, against 1.8% to 8.5% for CVSS.

Of the 91 exploited 2024 CVEs that CISA listed a week or more after publication, 6 were already in Thaghra's top 1% on day one.

## 2025 and 2026

| Model | Average precision | ROC AUC | Exploited in top 1% | In top 5% | Exploited among first 100 |
|---|---|---|---|---|---|
| Thaghra | 0.021 | 0.77 | 9.3% | 22.6% | 11 |
| CVSS base score | 0.022 | 0.79 | 10.8% | 37.8% | 9 |
| Vendor's past exploit rate | 0.016 | 0.72 | 7.1% | 25.0% | 7 |
| Text only | 0.033 | 0.77 | 13.8% | 29.9% | 18 |

Here the full model is no better than CVSS. The text-only model holds up best. Two reasons are likely: the vendors, CNAs and kinds of flaw that dominate new CVEs keep changing (the count of published CVEs more than doubled), and CISA has had little time to list the newest ones. A model meant for use would be refitted every few months; this one is kept fixed so that its test stays honest.

## Is a probability a probability?

On 2024, by rank:

| Band | CVEs | Average forecast | Share exploited |
|---|---|---|---|
| top 0.1% | 40 | 16.6% | 15.0% |
| 99-99.9% | 360 | 16.6% | 5.6% |
| 90-99% | 3,594 | 4.1% | 1.7% |
| bottom 90% | 35,943 | 0.3% | 0.2% |

The top bands are over-forecast by a factor of two to three. Treat the number as a ranking with a rough scale, not as a promise. The calibration table never has a step of fewer than 50 CVEs, so no score claims certainty.

## A leak that was found

The first version read a CVE's CVSS score from any "Secondary" source. That includes scores CISA adds through its Vulnrichment programme, often after it has seen a CVE exploited. The model learned it: having such a score was worth more than any word. Restricting scores to the CNA's own removed the leak; the test average precision fell from 0.099 to 0.072, which is the honest figure. A test in `tests/test_records.py` keeps it out.

## Limits

- The label misses exploitation CISA has not seen, and CISA lists some CVEs years later.
- NVD records are today's records. Descriptions are sometimes edited after publication, which can carry hindsight; the build drops the fields known to change, but not every edit.
- Some vendors write "is aware of a report that this issue may have been exploited" in the description itself. The model learns to trust that sentence, which is fair on day one but is not prediction.
