#!/usr/bin/env python3
"""
verify_endpoint.py -- confirm your WhoisFreaks NRD endpoint before relying on
the scheduled pipeline.

It hits the gtld feed for yesterday's date with your real key and prints
exactly what came back (status, content-type, size, first few domains), so you
can confirm the URL shape in config.py matches your subscription tier instead
of trusting an inference. Run once after setting WHOISFREAKS_API_KEY.

    export WHOISFREAKS_API_KEY=your_key
    python3 scripts/verify_endpoint.py
"""
from __future__ import annotations

import gzip
import io
import sys
from datetime import date, timedelta
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import config  # noqa: E402


def main() -> int:
    if not config.API_KEY:
        print("ERROR: set WHOISFREAKS_API_KEY first", file=sys.stderr)
        return 1

    target = (date.today() - timedelta(days=1)).isoformat()
    url = f"{config.BASE_URL}/gtld"
    params = {"apiKey": config.API_KEY, "whois": config.WHOIS_ENRICHED, "date": target}

    print(f"GET {url}")
    print(f"params: {dict(params, apiKey='***')}\n")

    resp = requests.get(url, params=params, timeout=config.REQUEST_TIMEOUT)
    print(f"HTTP {resp.status_code}")
    print(f"Content-Type: {resp.headers.get('Content-Type')}")
    print(f"Content-Length: {len(resp.content)} bytes\n")

    if resp.status_code != 200:
        print(resp.text[:500])
        print(
            "\nNon-200. Common causes: wrong base path for your tier, key not "
            "provisioned for the Domainer feed, or the date isn't published yet. "
            "Check your WhoisFreaks billing dashboard -> API Reference and set "
            "NRD_BASE_URL in .env accordingly.",
            file=sys.stderr,
        )
        return 2

    # Decompress (feed is gzip) and show a sample.
    try:
        with gzip.open(io.BytesIO(resp.content), "rt", errors="replace") as fh:
            body = fh.read()
        fmt = "gzip"
    except OSError:
        body = resp.content.decode("utf-8", errors="replace")
        fmt = "plain"

    lines = [l.strip() for l in body.splitlines() if l.strip()]
    print(f"Decoded as: {fmt}")
    print(f"Domains parsed: {len(lines)}")
    print("First 5:")
    for d in lines[:5]:
        print(f"  {d}")
    print("\nLooks good if the lines above are domains. You're ready to schedule.")
    return 0


if __name__ == "__main__":
    sys.exit(main())