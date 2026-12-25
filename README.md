# Thaghra · ثغرة

Ranks newly published CVEs by their chance of being exploited, from what is known on the day they appear.

[![ci](https://github.com/Mustafa-elsherif/thaghra-cve/actions/workflows/ci.yml/badge.svg)](https://github.com/Mustafa-elsherif/thaghra-cve/actions/workflows/ci.yml)
[![security](https://github.com/Mustafa-elsherif/thaghra-cve/actions/workflows/security.yml/badge.svg)](https://github.com/Mustafa-elsherif/thaghra-cve/actions/workflows/security.yml)
[![licence](https://img.shields.io/badge/licence-MIT-c0392b)](LICENSE)

A busy day brings more than a hundred new CVEs, and only a few of them are ever used by attackers. Teams usually sort them by CVSS score, which measures how bad a flaw would be, not how likely it is to be used. Thaghra reads each CVE as it was first published, before any exploit or advisory exists, and ranks it by the chance that CISA will list it as exploited.

[**Open the watch**](https://mustafa-elsherif.github.io/thaghra-cve/) · [Evaluation](docs/evaluation.md) · [Model card](docs/model_card.md) · [Data](docs/DATA.md)

![A watchtower of the Citadel of Qaitbay beside the three headline numbers](docs/images/hero.webp)

*Thaghra* (ثغرة) is Arabic for a breach in a wall, and the word for a software vulnerability; *thaghr* is a frontier fort, the name Alexandria carried for centuries. The page is built around a watchtower of the Citadel of Qaitbay on Alexandria's sea wall. It scores CVEs in your browser with the same weights file as the command line, and a test fails if the two ever disagree.

## Results

Trained on CVEs published before 2023, calibrated on 2023, and tested once on every CVE published in 2024 (39,937, of which 165 are now in CISA's catalogue):

![Exploited CVEs found by checking only a few. Tested on all of 2024. On 2025 and 2026 there is no gain over CVSS.](docs/diagrams/results.webp)

| | Thaghra | CVSS base score |
|---|---|---|
| Exploited CVEs found by checking the top 1% | **15.8%** (10.7 to 21.5) | 4.9% (1.8 to 8.5) |
| Found by checking the top 5% | 41.2% | 29.1% |
| Exploited among the first 100 | 15 | 5 |
| Average precision | 0.072 (0.040 to 0.111) | 0.030 |

Ranges are 95% bootstrap intervals. The model is a logistic regression over the words of the description, the weakness (CWE), vendor, the CNA that wrote the record and the CVSS vector, with 53,544 weights and nothing that runs code when loaded.

![On 2024, checking the top 1% finds 16% of the exploited CVEs with Thaghra and 5% with CVSS](docs/images/curve.webp)

**It does not hold up on newer CVEs.** On the 172,941 CVEs of 2025 and 2026 it is no better than CVSS (9.3% against 10.8% in the top 1%), and the plain text model beats both. The [evaluation](docs/evaluation.md) shows the whole comparison, the ablations, and a leak that was found and removed: an early version learned from CVSS scores that CISA adds to records after it sees exploitation.

## Run it

```bash
pip install git+https://github.com/Mustafa-elsherif/thaghra-cve
thaghra score --text "Unauthenticated remote code execution in the VPN gateway via a crafted request" \
              --cwe CWE-78 --cvss AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
thaghra rank nvd-answer.json --top 20      # an NVD API 2.0 answer or a yearly feed
```

Or in a container with no network:

```bash
docker build -t thaghra . && docker run --rm --network none thaghra score --text "..."
```

### As an MCP server

`thaghra serve-mcp` speaks the Model Context Protocol over stdio, with two tools: `score_cve` and `model_card`. Inputs are bounded and typed, unknown arguments are refused, and the server reads no files and opens no connections. In an MCP client's settings:

```json
{ "mcpServers": { "thaghra": { "command": "thaghra", "args": ["serve-mcp"] } } }
```

![The scorer on the page, with the tokens that pushed a CVE up](docs/images/score.webp)

<p align="center"><img src="docs/images/phone.webp" width="300" alt="The scorer on a phone"></p>

## Rebuild everything

```bash
pip install ".[build]"          # Python 3.12 or newer, for scikit-learn 1.10
python scripts/build_records.py   # downloads 11 pinned NVD feeds and CISA's catalogue, checks every SHA-256
python scripts/train.py           # fits on CVEs before 2023, picks the strength on 2023
python scripts/bands.py           # where the top 10%, 1% and 0.1% of 2024 began
python scripts/evaluate.py        # docs/results.json
python scripts/page_data.py       # docs/site/data.json
```

The build reads about 1.2 GB of compressed JSON and takes a few minutes on two CPU cores.

## How it works

![How it works. CVE record: As it was first published. Day-one fields: Later scores and notes are removed. Labels: CISA’s list of what was exploited, with dates. Calibrated model: A chance, and not a mark out of ten. Ranked day: Which few to patch first.](docs/diagrams/how-it-works.webp)

| Part | File |
|---|---|
| Pinned sources and checked downloads | [`source.py`](src/thaghra/source.py) |
| One row per CVE, keeping only day-one fields | [`records.py`](src/thaghra/records.py) |
| Labels from CISA's catalogue, with dates | [`kev.py`](src/thaghra/kev.py) |
| Tokens, written without dependencies | [`features.py`](src/thaghra/features.py) |
| Scoring and calibration | [`model.py`](src/thaghra/model.py) |
| The same scorer in JavaScript | [`docs/site/score.mjs`](docs/site/score.mjs) |
| Command line and MCP server | [`cli.py`](src/thaghra/cli.py), [`mcp.py`](src/thaghra/mcp.py) |

## بالعربية

ثغرة يرتّب الثغرات الأمنية الجديدة (CVE) يوم نشرها حسب احتمال أن يستغلها المهاجمون فعلًا، بدل الاعتماد على درجة الخطورة وحدها. تدرّب على الثغرات المنشورة حتى 2022، واختُبر مرة واحدة على كل ثغرات 2024: فحص أعلى 1% من قائمته يكشف 16% من الثغرات التي استُغلت، مقابل 5% فقط عند الترتيب بدرجة CVSS. لكنه على ثغرات 2025 و2026 لا يتفوق على CVSS، وهذا مكتوب بوضوح في التقييم. يعمل في المتصفح وفي سطر الأوامر وكخادم MCP.

## Credits

Data: the [National Vulnerability Database](https://nvd.nist.gov/) through the daily feeds republished by [Fraunhofer FKIE](https://github.com/fkie-cad/nvd-json-data-feeds), and CISA's [Known Exploited Vulnerabilities catalogue](https://github.com/cisagov/kev-data). Photograph: a watchtower of the Citadel of Qaitbay by Slyronit, CC BY-SA 4.0. Typefaces: Spectral, Atkinson Hyperlegible, IBM Plex Mono and Aref Ruqaa, SIL Open Font License. See [CREDITS.md](CREDITS.md).

Code: MIT, Mustafa ElSherif.
