#!/usr/bin/env python3
"""
fetch_nrd_feed.py -- sync the WhoisFreaks NRD feed into a Zeek Intel file.

What it does on each run:
  1. Work out which days in the retention window we don't already have cached.
  2. Fetch only those days from WhoisFreaks (normally just yesterday = 2 calls:
     one gtld, one cctld). Response is gzipped plain text, one domain per line.
  3. Expire cache files that have aged out of the window.
  4. Merge the whole window into a deduplicated {domain: first_seen_date} map.
  5. Write a Zeek Intel-format file (tab-separated, #fields header) atomically.
     Domains that left the window since the last run are written once more with
     meta.remove=T, because Zeek only drops an indicator when it is told to.

Zeek watches the intel file it loaded and hot-reloads on change, so on a
standalone sensor rewriting the file is all that's needed. On a cluster /
Corelight, run scripts/reload_zeek.py afterwards (see the cron unit).

Usage:
    export WHOISFREAKS_API_KEY=your_key
    python3 src/fetch_nrd_feed.py            # normal daily run (fetch missing days)
    python3 src/fetch_nrd_feed.py --backfill # fill the entire retention window
    python3 src/fetch_nrd_feed.py --dry-run  # fetch+merge but don't touch the intel file
"""
from __future__ import annotations

import argparse
import gzip
import io
import logging
import os
import sys
import tempfile
from collections.abc import Iterator
from datetime import date, timedelta
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config  # noqa: E402
from cache_manager import CacheManager  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [wf-zeek-nrd] %(levelname)s %(message)s",
)
logger = logging.getLogger("wf-zeek-nrd.fetch")


# --------------------------------------------------------------------------
# Fetch + parse
# --------------------------------------------------------------------------
def fetch_feed(feed: str, day: str) -> set[str]:
    """
    Download one feed (gtld|cctld) for one date and return a set of domains.

    The WhoisFreaks domains-only feed comes back gzip-compressed with one
    domain per line. We decompress in memory and normalise each line.
    """
    if not config.API_KEY:
        raise RuntimeError("WHOISFREAKS_API_KEY is not set")

    url = f"{config.BASE_URL}/{feed}"
    params = {
        "apiKey": config.API_KEY,
        "whois": config.WHOIS_ENRICHED,  # "false" -> domains only
        "date": day,
    }
    logger.info("fetching %s for %s", feed, day)
    resp = requests.get(url, params=params, timeout=config.REQUEST_TIMEOUT)
    resp.raise_for_status()

    raw = resp.content
    # The body is gzip; fall back to plain text if a tier ever serves it raw.
    try:
        with gzip.open(io.BytesIO(raw), "rt", encoding="utf-8", errors="replace") as fh:
            body = fh.read()
    except OSError:
        body = raw.decode("utf-8", errors="replace")

    return _parse_domains(body)


def _parse_domains(body: str) -> set[str]:
    domains: set[str] = set()
    for line in body.splitlines():
        d = line.strip().lower().rstrip(".")
        # Skip blanks, comments, and obvious header/garbage lines.
        if d and "." in d and not d.startswith("#"):
            domains.add(d)
    return domains


# --------------------------------------------------------------------------
# Write Zeek Intel file
# --------------------------------------------------------------------------
INTEL_FIELDS = (
    "indicator", "indicator_type", "meta.source", "meta.desc", "meta.url", "meta.remove",
)


def departed_domains(first_seen: dict[str, str], path: Path) -> Iterator[tuple[str, str]]:
    """
    Yield (domain, source) for each live row in the intel file at `path` whose
    domain is no longer in the window. Rows already marked for removal are
    skipped, so each domain is removed once and the file does not keep growing.

    Reads line by line, and also accepts files written before meta.remove existed.
    """
    if not path.exists():
        return
    with path.open(encoding="utf-8", errors="replace") as fh:
        header = fh.readline().rstrip("\n").split("\t")
        if header[0] != "#fields":
            logger.warning("%s has no #fields header, cannot tell which domains left", path)
            return
        columns = header[1:]
        for line in fh:
            row = dict(zip(columns, line.rstrip("\n").split("\t")))
            domain, source = row.get("indicator"), row.get("meta.source")
            if not domain or not source or row.get("meta.remove") == "T":
                continue
            if domain not in first_seen:
                yield domain, source


def write_intel_file(first_seen: dict[str, str], out_path: Path) -> int:
    """
    Write the merged domain map as a Zeek Intel file (atomic replace).

    Format (tab-separated, per the Zeek Intel framework):
        #fields<TAB>indicator<TAB>indicator_type<TAB>meta.source<TAB>meta.desc<TAB>meta.url<TAB>meta.remove
        example.com<TAB>Intel::DOMAIN<TAB>WhoisFreaks-NRD<TAB>NRD first seen 2026-07-15<TAB>-<TAB>F
        old.com<TAB>Intel::DOMAIN<TAB>WhoisFreaks-NRD<TAB>-<TAB>-<TAB>T

    meta.desc carries the first-seen date so an analyst reading intel.log can
    tell how fresh the matched domain is without a second lookup.

    meta.remove=T makes Zeek drop the domain, for our source only. Zeek keeps
    indicators that merely disappear from the file, so without these rows its
    memory grows until it restarts. Returns the number of live domains.
    """
    out_path.parent.mkdir(parents=True, exist_ok=True)
    header = "\t".join(("#fields", *INTEL_FIELDS)) + "\n"
    source = config.INTEL_SOURCE

    fd, tmp = tempfile.mkstemp(dir=str(out_path.parent), suffix=".tmp")
    count = removed = 0
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(header)
            for domain in sorted(first_seen):
                day = first_seen[domain]
                desc = f"NRD first seen {day}"
                fh.write(f"{domain}\tIntel::DOMAIN\t{source}\t{desc}\t-\tF\n")
                count += 1
            # Still the previous file: os.replace() only happens below.
            for domain, old_source in departed_domains(first_seen, out_path):
                fh.write(f"{domain}\tIntel::DOMAIN\t{old_source}\t-\t-\tT\n")
                removed += 1
        os.replace(tmp, out_path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)

    logger.info("wrote %d indicators, %d removals -> %s", count, removed, out_path)
    return count


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------
def sync(backfill: bool, dry_run: bool) -> int:
    cache = CacheManager(config.NRD_CACHE_DIR, config.TLD_SETS)
    retention = config.NRD_RETENTION_DAYS

    for feed in config.TLD_SETS:
        if backfill:
            days = cache.window_days(retention)
        else:
            days = cache.missing_days(feed, retention)

        if not days:
            logger.info("%s: cache already current, nothing to fetch", feed)
            continue

        for day in days:
            try:
                domains = fetch_feed(feed, day)
            except requests.HTTPError as e:
                # A missing day (e.g. feed not published yet) shouldn't abort the
                # whole run -- log and move on; we'll pick it up next time.
                logger.warning("skip %s %s: HTTP %s", feed, day,
                               getattr(e.response, "status_code", "?"))
                continue
            if domains:
                cache.save(feed, day, domains)
            else:
                logger.warning("%s %s returned no domains", feed, day)

    # Age out anything outside the window, then rebuild the intel file.
    cache.expire(retention)
    first_seen = cache.merge_with_first_seen(retention)

    if not first_seen:
        logger.error("merged set is empty -- refusing to overwrite intel file")
        return 1

    if dry_run:
        logger.info("[dry-run] would write %d indicators to %s",
                    len(first_seen), config.NRD_OUTPUT_FILE)
        return 0

    write_intel_file(first_seen, config.NRD_OUTPUT_FILE)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Sync WhoisFreaks NRD feed into a Zeek Intel file")
    ap.add_argument("--backfill", action="store_true",
                    help="fetch the entire retention window, not just missing days")
    ap.add_argument("--dry-run", action="store_true",
                    help="fetch and merge but do not write the intel file")
    args = ap.parse_args()
    try:
        return sync(backfill=args.backfill, dry_run=args.dry_run)
    except Exception as e:  # noqa: BLE001
        logger.error("fatal: %s", e)
        return 1


if __name__ == "__main__":
    sys.exit(main())