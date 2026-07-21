"""
cache_manager.py -- per-day disk cache for the raw WhoisFreaks NRD feed.

Design (identical in spirit to the cache in wf-bind9-nrd-rpz and
wf-suricata-nrd-feed):

  * One gzip file per feed per day:  {cache_dir}/{feed}/{YYYY-MM-DD}.txt.gz
  * Each file is a plain newline-separated, deduplicated, sorted domain list.
  * Writes are atomic (temp file + os.replace) so a crashed run never leaves a
    half-written cache file that a later run would trust.
  * Merging walks every cached day inside the retention window and returns each
    domain tagged with the EARLIEST date it was seen -- that first-seen date
    becomes the domain's "age" signal in the Zeek intel file.

Keeping the cache as dumb per-day text files (rather than one giant blob) is
what lets the fetcher pull only the day(s) it's missing instead of
re-downloading the whole window every night.
"""
from __future__ import annotations

import gzip
import logging
import os
import tempfile
from datetime import date, timedelta
from pathlib import Path

logger = logging.getLogger("wf-zeek-nrd.cache")


class CacheManager:
    def __init__(self, cache_dir: Path, feeds: list[str]):
        self.cache_dir = Path(cache_dir)
        self.feeds = feeds
        for feed in feeds:
            (self.cache_dir / feed).mkdir(parents=True, exist_ok=True)

    # -- paths --------------------------------------------------------------
    def _path(self, feed: str, day: str) -> Path:
        return self.cache_dir / feed / f"{day}.txt.gz"

    def has(self, feed: str, day: str) -> bool:
        p = self._path(feed, day)
        # Treat a zero-byte file as absent so a previously-empty fetch retries.
        return p.exists() and p.stat().st_size > 0

    # -- write --------------------------------------------------------------
    def save(self, feed: str, day: str, domains: set[str]) -> None:
        """Atomically write a day's deduplicated, sorted domain list."""
        target = self._path(feed, day)
        target.parent.mkdir(parents=True, exist_ok=True)
        cleaned = sorted(d for d in domains if d)
        fd, tmp = tempfile.mkstemp(dir=str(target.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as raw:
                with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz:
                    gz.write(("\n".join(cleaned) + "\n").encode("utf-8"))
            os.replace(tmp, target)
            logger.info("cached %s %s: %d domains", feed, day, len(cleaned))
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)

    # -- read ---------------------------------------------------------------
    def load(self, feed: str, day: str) -> set[str]:
        p = self._path(feed, day)
        if not self.has(feed, day):
            return set()
        with gzip.open(p, "rt", encoding="utf-8", errors="replace") as fh:
            return {line.strip() for line in fh if line.strip()}

    # -- window helpers -----------------------------------------------------
    def window_days(self, retention_days: int, end: date | None = None) -> list[str]:
        """
        The list of dates the window should contain, newest first.

        `end` defaults to *yesterday* because WhoisFreaks publishes the previous
        day's registrations; today's file usually isn't ready yet.
        """
        end = end or (date.today() - timedelta(days=1))
        return [(end - timedelta(days=i)).isoformat() for i in range(retention_days)]

    def missing_days(self, feed: str, retention_days: int) -> list[str]:
        return [d for d in self.window_days(retention_days) if not self.has(feed, d)]

    # -- merge --------------------------------------------------------------
    def merge_with_first_seen(self, retention_days: int) -> dict[str, str]:
        """
        Merge every feed across the retention window into a single mapping of
        {domain: earliest_date_seen}. Earliest date wins so a domain that shows
        up in several daily files (common for late-publishing ccTLDs) is aged
        from when it *first* appeared, not the most recent copy.
        """
        first_seen: dict[str, str] = {}
        # Oldest -> newest so the first time we insert a domain is its earliest date.
        for day in sorted(self.window_days(retention_days)):
            for feed in self.feeds:
                for domain in self.load(feed, day):
                    first_seen.setdefault(domain, day)
        logger.info(
            "merged window: %d unique domains across %d day(s)",
            len(first_seen),
            retention_days,
        )
        return first_seen

    # -- expiry -------------------------------------------------------------
    def expire(self, retention_days: int) -> int:
        """Delete cached day-files older than the retention window. Returns count."""
        keep = set(self.window_days(retention_days))
        removed = 0
        for feed in self.feeds:
            feed_dir = self.cache_dir / feed
            if not feed_dir.exists():
                continue
            for f in feed_dir.glob("*.txt.gz"):
                day = f.name[: -len(".txt.gz")]
                if day not in keep:
                    f.unlink()
                    removed += 1
        if removed:
            logger.info("expired %d cache file(s) outside the %d-day window", removed, retention_days)
        return removed