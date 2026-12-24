# Model card

**What it does.** Gives a newly published CVE a probability of being added to CISA's Known Exploited Vulnerabilities catalogue, from what its record holds on the day it appears. Its intended use is ordering a team's review queue; it is not a decision that a CVE is safe or unsafe.

**Model.** L2-regularised logistic regression (scikit-learn, strength 1.0 chosen on 2023) over binary tokens: words and word pairs of the description with version numbers and filler removed, the CWE, vendor, product, CNA, whether a CNA score exists, the score's integer part and each CVSS 3 vector field. Raw scores are mapped to probabilities by a monotone table fitted on 2023 with at least 50 CVEs per step. 53,544 weights, 16 steps.

**Training data.** 113,693 CVEs published from 2016 to 2022, 837 of them in the catalogue at the pinned commit. NVD feed release `v2026.12.24-010015`, KEV commit `2907ab2`.

**Evaluation.** All 39,937 CVEs of 2024: 15.8% of the exploited ones are in the top 1%, against 4.9% for CVSS. On 2025 and 2026 it is no better than CVSS. Details in [evaluation.md](evaluation.md).

**Known weaknesses.**
- Over-forecasts its top bands by two to three times.
- Leans on vendors and CNAs with exploited histories; a new vendor starts with no such signal.
- Learned from CISA's catalogue, which covers what US government partners have seen and is not a census of exploitation.
- Reads English descriptions only.

**What it should not be used for.** Deciding not to patch; judging a vendor; any automated action without a person reviewing it.

**Security of the file.** The weights file is gzip-compressed JSON with a format tag. Loading checks the tag, that every weight is a finite number and that the calibration table is ordered. Nothing in it can run code, unlike pickle files.
