"""Writes stratum_open/checks/popular/{pypi,npm,crates}.txt: the most-downloaded
packages on each registry, which the look-alike check never flags.

A new dependency one typo away from a popular package is flagged as a likely
typosquat, unless it's a popular package itself. The hand-kept lists in
popular.py are the names compared against; these files are the much longer
lists of packages so widely used that one is rarely a typosquat (#50, A3). The
look-alike check reads them; nothing here is compared against.

    python scripts/popular_packages.py

Run it before a release. It reads:
- PyPI: the 15,000 most-downloaded projects of the last 30 days, from
  https://hugovk.dev/top-pypi-packages/ (built from PyPI's BigQuery data);
- npm: npm-high-impact's `topDownload` list, packages with more than about a
  million downloads a week, sorted by downloads (MIT, https://github.com/wooorm/npm-high-impact);
- crates.io: its own API, sorted by downloads in the last 90 days.

Each file keeps the top TOP[registry] names, sorted alphabetically, so a run's
diff shows only the names that came and went. Nothing downloaded is run.

The names change the check only where they look like one compared against. Those
go in popular/lookalikes.txt as well, and the new ones are printed: check that
each is its own package before you commit it. One that people install by mistake
for the name it looks like goes in popular.MISTAKEN. After a change to popular.py
alone, write_lookalikes() brings that file back in step without a download.
"""

from __future__ import annotations

import io
import json
import re
import sys
import tarfile
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from stratum_open.checks.dependencies import lookalike  # noqa: E402
from stratum_open.checks.popular import _established  # noqa: E402

OUT = ROOT / "stratum_open" / "checks" / "popular"
# How many of each registry's names are kept, as measured in #50's A3: a list this long
# exempts the packages the look-alike check flagged in #237 and many more like them.
TOP = {"pypi": 10_000, "npm": 10_000, "crates": 8_000}
AGENT = "stratum-open popular-packages script (https://github.com/stratum-org/stratum-open)"
PYPI = "https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json"
NPM = "https://registry.npmjs.org/npm-high-impact/latest"
CRATES = "https://crates.io/api/v1/crates"


def main() -> int:
    session = requests.Session()
    session.headers["User-Agent"] = AGENT
    lists = {"pypi": pypi(session), "npm": npm(session), "crates": crates(session, TOP["crates"])}
    OUT.mkdir(exist_ok=True)
    today = datetime.now(timezone.utc).date().isoformat()
    for registry, (names, source) in lists.items():
        found = len(set(names[: TOP[registry]]))  # crates.io's ranking can move between two pages, and repeat a name
        if found < TOP[registry]:
            sys.exit(f"{registry}: only {found} names from {source}, fewer than the {TOP[registry]} kept; nothing written.")
    for registry, (names, source) in lists.items():
        kept = sorted(set(names[: TOP[registry]]))
        header = [f"# The {TOP[registry]:,} most-downloaded packages on {registry}, from {source}, on {today}.",
                  "# Written by scripts/popular_packages.py; the look-alike check never flags these, apart from popular.MISTAKEN."]
        (OUT / f"{registry}.txt").write_text("\n".join(header + kept) + "\n", encoding="utf-8", newline="\n")
        print(f"{registry}: {len(kept)} names")
    write_lookalikes()
    return 0


def write_lookalikes() -> None:
    path = OUT / "lookalikes.txt"
    before = path.read_text(encoding="utf-8").splitlines()
    header = ["# The names in the lists beside this one that look like a name the look-alike check compares against,",
              "# as `registry name similar`. They'd be flagged if they weren't in the lists, so check that a new one is",
              "# its own package; one people install by mistake goes in popular.MISTAKEN. Written by scripts/popular_packages.py."]
    lines = lookalikes()
    path.write_text("\n".join(header + lines) + "\n", encoding="utf-8", newline="\n")
    for line in lines:
        if line not in before:
            print(f"new look-alike, check it's its own package: {line}")


def lookalikes() -> list[str]:
    return [f"{registry} {name} {similar}" for registry in TOP for name in sorted(_established(registry))
            if (similar := lookalike(name, registry, established=False))]


def pypi(session: requests.Session) -> tuple[list[str], str]:
    data = session.get(PYPI, timeout=60).json()
    return [row["project"] for row in data["rows"]], f"hugovk.dev/top-pypi-packages ({data.get('last_update', '?')[:10]})"


def npm(session: requests.Session) -> tuple[list[str], str]:
    latest = session.get(NPM, timeout=60).json()
    tarball = session.get(latest["dist"]["tarball"], timeout=60).content
    with tarfile.open(fileobj=io.BytesIO(tarball)) as archive:
        text = archive.extractfile("package/lib/top-download.js").read().decode("utf-8")
    return re.findall(r"'([^']+)'", text), f"npm-high-impact {latest['version']}"


def crates(session: requests.Session, wanted: int) -> tuple[list[str], str]:
    names: list[str] = []
    page = 1
    while len(names) < wanted:
        response = session.get(CRATES, params={"sort": "recent-downloads", "per_page": 100, "page": page}, timeout=60)
        response.raise_for_status()
        found = [crate["name"] for crate in response.json()["crates"]]
        if not found:
            break
        names += found
        page += 1
        time.sleep(1.5)  # crates.io asks crawlers for at most one request a second
    return names, "the crates.io API (recent downloads)"


if __name__ == "__main__":
    raise SystemExit(main())
