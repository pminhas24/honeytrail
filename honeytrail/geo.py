"""Country lookup.

Real data uses the DB-IP "IP to Country Lite" database: free, no account, CC BY
4.0. The licence requires a link to DB-IP.com on pages that show the results;
site/index.html carries it. Synthetic data uses the made-up table in sample.py.
"""

from __future__ import annotations

import gzip
import ipaddress
import re
import shutil
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from .sample import COUNTRY_NETS

UNKNOWN = "ZZ"
URL = "https://download.db-ip.com/free/dbip-country-lite-{:%Y-%m}.mmdb.gz"
MAX_BYTES = 100_000_000

Lookup = Callable[[str], str]


def synthetic_lookup() -> Lookup:
    nets = [(ipaddress.ip_network(net), code) for net, code in COUNTRY_NETS.items()]

    def lookup(ip: str) -> str:
        address = ipaddress.ip_address(ip)
        return next((code for net, code in nets if address in net), UNKNOWN)

    return lookup


def database_lookup(path: Path) -> Lookup:
    import maxminddb

    reader = maxminddb.open_database(path)

    def lookup(ip: str) -> str:
        record = reader.get(ip)
        country = record.get("country") if isinstance(record, dict) else None
        code = country.get("iso_code") if isinstance(country, dict) else None
        return code if isinstance(code, str) and re.fullmatch(r"[A-Z]{2}", code) else UNKNOWN

    return lookup


def download(folder: Path, today: date | None = None) -> Path:
    """Fetch this month's database, or last month's if it is not out yet."""
    folder.mkdir(parents=True, exist_ok=True)
    month = (today or datetime.now(UTC).date()).replace(day=1)
    for candidate in (month, (month - timedelta(days=1)).replace(day=1)):
        target = folder / f"dbip-country-lite-{candidate:%Y-%m}.mmdb"
        if target.exists():
            return target
        request = urllib.request.Request(  # noqa: S310 - fixed https URL
            URL.format(candidate), headers={"User-Agent": "honeypot-stats-exporter"}
        )
        partial = target.with_suffix(".part")
        try:
            with (
                urllib.request.urlopen(request, timeout=60) as response,  # noqa: S310
                gzip.open(response) as source,
                open(partial, "wb") as out,
            ):
                shutil.copyfileobj(_Limited(source, MAX_BYTES), out)
        except urllib.error.HTTPError as error:
            if error.code == 404:
                continue
            raise
        database_lookup(partial)("192.0.2.1")  # refuse a file that does not parse
        partial.replace(target)
        return target
    raise RuntimeError("DB-IP has no database for this month or last month")


class _Limited:
    def __init__(self, source, limit: int) -> None:
        self.source, self.left = source, limit

    def read(self, size: int = -1) -> bytes:
        data = self.source.read(size)
        self.left -= len(data)
        if self.left < 0:
            raise RuntimeError("GeoIP download is larger than expected")
        return data
