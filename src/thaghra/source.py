"""The pinned public sources, and a download that refuses any byte it was not promised.

NVD records come from fkie-cad/nvd-json-data-feeds, which republishes the NVD API as yearly
files every day; one daily release is pinned. CISA's Known Exploited Vulnerabilities catalogue
comes from CISA's own repository at a pinned commit.
"""

from __future__ import annotations

import hashlib
import os
import urllib.request
from pathlib import Path

NVD_RELEASE = "v2026.12.24-010015"
NVD_URL = (
    "https://github.com/fkie-cad/nvd-json-data-feeds/releases/download/{release}/CVE-{year}.json.xz"
)
KEV_COMMIT = "2907ab2297f5f3350e92cc0e1359bcc703371a57"
KEV_URL = f"https://raw.githubusercontent.com/cisagov/kev-data/{KEV_COMMIT}/known_exploited_vulnerabilities.json"

YEARS = range(2016, 2027)
SHA256 = {
    "CVE-2016.json.xz": "a8e86012f0a1ad9cba2051934b9b9186e019a9c5ae3313257b2c9461c9b71144",
    "CVE-2017.json.xz": "9cf4f2fa46429e28604e28edceaf112242febc644ccc3772657f4dc85d21efc8",
    "CVE-2018.json.xz": "589bda88acc0c43273149ae6befc539911f662b759c2147c917b647ad3e10b20",
    "CVE-2019.json.xz": "0c2243b8f817ef0e1e3fa45214664ad31965e32256185d5a62855e36d6b1e0a0",
    "CVE-2020.json.xz": "dcf0e00b6e39bcc3919c425f265cab6db95ca0190b6369b265d2d4dd9d7f2143",
    "CVE-2021.json.xz": "da2daa7dd0bd4a50f5e88fcea6127269ac6542ae779e39cf2b9489f340b30860",
    "CVE-2022.json.xz": "5b9c08886b076a13ab2650057999b2470fe16e469e81e6668d6b9232d05f519c",
    "CVE-2023.json.xz": "65261adc4219ff4acf577e9575dadbfe9ab2726cc3276602af17f4e80329f096",
    "CVE-2024.json.xz": "f307f5d9849822ea52ab9dadbd5f63daa3089ca496e750d9757f02d249571d8d",
    "CVE-2025.json.xz": "27cd51c2fcde05fea74776f35735823c79c36a2b9869c2717b058fa392a02dff",
    "CVE-2026.json.xz": "fffacfa39723241596d5eacd46de11ab45bd7a0ba4959a13009f4fd2472cd924",
    "known_exploited_vulnerabilities.json": "a3f9e35384b410faf0a31248ec922163be10495022af76ba2086c2890a20ca4b",
}


class ChecksumError(RuntimeError):
    """A file does not have the content that was pinned."""


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def check(path: Path) -> Path:
    expected = SHA256[path.name]
    if digest(path) != expected:
        raise ChecksumError(f"{path.name} does not match its pinned SHA-256")
    return path


def _download(url: str, target: Path) -> None:
    if not url.startswith("https://"):
        raise ValueError("only https sources are read")
    partial = target.with_name(target.name + ".part")
    agent = "thaghra (+https://github.com/Mustafa-elsherif/thaghra-cve)"
    request = urllib.request.Request(url, headers={"User-Agent": agent})  # noqa: S310 (https checked above)
    with urllib.request.urlopen(request, timeout=300) as response, partial.open("wb") as out:  # noqa: S310
        while block := response.read(1 << 20):
            out.write(block)
    if digest(partial) != SHA256[target.name]:
        partial.unlink()
        raise ChecksumError(f"{target.name} does not match its pinned SHA-256")
    os.replace(partial, target)


def fetch(folder: Path) -> list[Path]:
    """Every source file, downloaded once and checked every time."""
    folder.mkdir(parents=True, exist_ok=True)
    wanted = [
        (NVD_URL.format(release=NVD_RELEASE, year=y), folder / f"CVE-{y}.json.xz") for y in YEARS
    ]
    wanted.append((KEV_URL, folder / "known_exploited_vulnerabilities.json"))
    for url, target in wanted:
        if not target.exists():
            _download(url, target)
        check(target)
    return [target for _, target in wanted]
