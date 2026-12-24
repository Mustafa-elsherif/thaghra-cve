# Data

**NVD records.** The National Vulnerability Database, as republished every day by Fraunhofer FKIE in [nvd-json-data-feeds](https://github.com/fkie-cad/nvd-json-data-feeds). Release `v2026.12.24-010015` is pinned; eleven yearly files (2016 to 2026) are downloaded and each is checked against its SHA-256 in [`source.py`](../src/thaghra/source.py) before it is read. NVD data is a work of the US government and is not subject to copyright in the United States.

**Labels.** CISA's [Known Exploited Vulnerabilities catalogue](https://github.com/cisagov/kev-data) at commit `2907ab2297f5f3350e92cc0e1359bcc703371a57`, checked the same way. A CVE counts as exploited if it is in the catalogue; the date it was added gives how long after publication that happened.

**What each row keeps.** ID, publication date, CNA, English description, CWEs, the first vendor and product named by the CNA (or by NVD's configuration if the CNA named none), and the CNA's own CVSS 3 score and vector. Rejected records are dropped.

**What is left out on purpose.** References and their tags, CVSS scores from anyone other than the CNA (including CISA's Vulnrichment scores), SSVC decisions and the KEV fields that NVD copies into its records. All of them can be added after exploitation is known.

**What is in this repository.** The trained weights, the evaluation results, 300 parity cases and the page's watch list. The feeds themselves (about 1.2 GB) are downloaded by `scripts/build_records.py`.
