"""
config.py -- central configuration for the WhoisFreaks -> Zeek NRD integration.

Every value is overridable via an environment variable (see .env.example), so
the same code runs unchanged on a laptop sensor, a zeekctl cluster, or a
Corelight fleet. Nothing secret is hard-coded here -- the API key only ever
comes from the environment.

Naming here is deliberately kept consistent with the sibling WhoisFreaks
integrations (wf-bind9-nrd-rpz, wf-suricata-nrd-feed): NRD_RETENTION_DAYS,
NRD_CACHE_DIR, NRD_BASE_URL, so anyone who has run one of those will find the
knobs where they expect them.
"""
from __future__ import annotations

import os
from pathlib import Path


def get(name: str, default: str | None = None) -> str | None:
    """Read an environment variable, trimming accidental whitespace."""
    val = os.environ.get(name, default)
    return val.strip() if isinstance(val, str) else val


# --- Credentials -----------------------------------------------------------
# The API key is read ONLY from the environment. Never commit a real key.
API_KEY = get("WHOISFREAKS_API_KEY")

# --- WhoisFreaks endpoint --------------------------------------------------
# Verified against WhoisFreaks' file-download service (files.whoisfreaks.com)
# and the documented /download/domainer/{gtld,cctld} shape shared by their NRD
# and expired/dropped-domain feeds. The domains-only list (whois=false) is all
# this integration needs. Run scripts/verify_endpoint.py once with your real
# key before trusting the scheduled pipeline -- the exact path can differ by
# subscription tier.
BASE_URL = get("NRD_BASE_URL", "https://files.whoisfreaks.com/v3.1/download/domainer")

# The two feed families WhoisFreaks segments NRDs into.
TLD_SETS = ["gtld", "cctld"]

# whois=false -> plain domain list (no WHOIS enrichment); this is what we ingest.
WHOIS_ENRICHED = get("NRD_WHOIS", "false")

# --- Rolling retention window ----------------------------------------------
# How many days of daily NRD files to keep merged into the live intel file.
# A domain stays "newly registered" (and stays in the feed) for this many days
# after we first see it, then ages out. Larger windows catch slow-burn
# infrastructure but cost RAM on the Zeek side: at roughly 550k domains/day, 10
# days is ~5.5M indicators and ~7 GB on a standalone sensor (table in README.md).
NRD_RETENTION_DAYS = int(get("NRD_RETENTION_DAYS", "10"))

# --- Filesystem locations --------------------------------------------------
# Per-day cache of raw feed files (one gzip per feed per day). Survives across
# runs so we only ever fetch the days we don't already have.
NRD_CACHE_DIR = Path(get("NRD_CACHE_DIR", "/var/lib/wf-zeek-nrd/cache"))

# The Zeek Intel file this integration writes. Point Zeek at this exact path
# with `redef Intel::read_files += { "..." };` (the provided zeek/nrd-intel.zeek
# does this for you). Zeek watches this file and hot-reloads it on change.
NRD_OUTPUT_FILE = Path(
    get("NRD_OUTPUT_FILE", "/opt/zeek/share/zeek/site/intel/whoisfreaks-nrd.intel")
)

# --- Intel metadata --------------------------------------------------------
# meta.source value written into every indicator row. This is what shows up in
# intel.log's `sources` field, so analysts can tell an NRD hit apart from other
# intel feeds at a glance.
INTEL_SOURCE = get("NRD_INTEL_SOURCE", "WhoisFreaks-NRD")

# --- HTTP behaviour --------------------------------------------------------
REQUEST_TIMEOUT = int(get("NRD_REQUEST_TIMEOUT", "180"))