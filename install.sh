#!/usr/bin/env bash
# install.sh -- portable setup for the WhoisFreaks -> Zeek NRD integration.
#
# Works on any platform where Zeek runs: Linux (any distro), macOS (Homebrew),
# and *BSD. It does NOT install Zeek and does NOT store your API key -- it only
# lays down a Python virtualenv, directories, and the Zeek policy, then wires
# local.zeek. Idempotent: safe to re-run.
#
# Portability choices:
#   * Locates Zeek via `zeek-config` (falls back to common prefixes) instead of
#     hard-coding /opt/zeek, so Homebrew / source / package installs all work.
#   * Uses a virtualenv, avoiding the Debian/Ubuntu-only
#     `pip --break-system-packages` flag. Falls back gracefully if `venv` is
#     unavailable.
#   * Uses `sudo` only for targets that aren't already writable by you (so a
#     user-writable Homebrew prefix needs no root at all).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# --------------------------------------------------------------------------
# Privilege + path helpers (only escalate when genuinely needed)
# --------------------------------------------------------------------------
run_root() {
    if [ "$(id -u)" -eq 0 ]; then "$@"
    elif command -v sudo >/dev/null 2>&1; then sudo "$@"
    else echo "ERROR: this step needs root and sudo isn't available: $*" >&2; exit 1
    fi
}

# True if the nearest EXISTING ancestor of $1 is writable by the current user.
path_writable() {
    local d="$1"
    while [ ! -e "$d" ] && [ "$d" != "/" ] && [ -n "$d" ]; do d="$(dirname "$d")"; done
    [ -w "$d" ]
}

priv_mkdir() {  # dir
    if path_writable "$1"; then mkdir -p "$1"; else run_root mkdir -p "$1"; fi
}
priv_install() {  # src dst
    local dstdir; dstdir="$(dirname "$2")"
    if path_writable "$dstdir"; then cp "$1" "$2"; else run_root cp "$1" "$2"; fi
}
append_line() {  # line file
    local line="$1" file="$2"
    if [ -f "$file" ] && grep -qF "$line" "$file" 2>/dev/null; then return 0; fi
    if path_writable "$(dirname "$file")" && { [ ! -e "$file" ] || [ -w "$file" ]; }; then
        printf '%s\n' "$line" >> "$file"
    else
        printf '%s\n' "$line" | run_root tee -a "$file" >/dev/null
    fi
}

# --------------------------------------------------------------------------
# 1. Locate Zeek (portable: zeek-config first, then common prefixes)
# --------------------------------------------------------------------------
find_zeek_config() {
    if command -v zeek-config >/dev/null 2>&1; then command -v zeek-config; return 0; fi
    local p
    for p in /opt/zeek /usr/local /usr /opt/homebrew /usr/local/zeek /opt/corelight; do
        if [ -x "$p/bin/zeek-config" ]; then echo "$p/bin/zeek-config"; return 0; fi
    done
    return 1
}

ZEEK_CONFIG="$(find_zeek_config || true)"
if [ -n "${ZEEK_CONFIG:-}" ]; then
    SITE_DIR="$("$ZEEK_CONFIG" --site_dir)"
    echo "==> Found Zeek via $ZEEK_CONFIG"
    echo "    site dir: $SITE_DIR"
elif [ -n "${ZEEK_SITE:-}" ]; then
    # Explicit override: user knows their layout (e.g. a build box, or Zeek not
    # on PATH). Proceed, but they've taken responsibility for the path.
    SITE_DIR="$ZEEK_SITE"
    echo "==> zeek-config not found; using ZEEK_SITE=$SITE_DIR as instructed"
else
    # No Zeek and no override. Do NOT silently create placeholder dirs and march
    # on -- that just hides the real problem. Stop and tell the user plainly.
    cat >&2 <<'ERR'
==> ERROR: Zeek not found.

    This script installs the *integration*, not Zeek itself. It couldn't find
    `zeek-config` on your PATH, which means Zeek probably isn't installed (or
    /opt/zeek/bin isn't on PATH).

    Install Zeek first:
      Download page : https://zeek.org/get-zeek/
      Install guide : https://docs.zeek.org/en/current/install.html
      Linux binaries: https://github.com/zeek/zeek/wiki/Binary-Packages

    Then make sure it's reachable:
      echo 'export PATH=/opt/zeek/bin:$PATH' >> ~/.bashrc && source ~/.bashrc
      zeek --version

    ...and re-run ./install.sh

    (Only building the feed on a box without Zeek? Re-run with an explicit
     site dir, e.g.:  ZEEK_SITE=/opt/zeek/share/zeek/site ./install.sh)
ERR
    exit 1
fi

INTEL_DIR="$SITE_DIR/intel"
INTEL_FILE="${NRD_OUTPUT_FILE:-$INTEL_DIR/whoisfreaks-nrd.intel}"
CACHE_DIR="${NRD_CACHE_DIR:-/var/lib/wf-zeek-nrd/cache}"

# --------------------------------------------------------------------------
# 2. Python environment (virtualenv preferred; graceful fallbacks)
# --------------------------------------------------------------------------
VENV="$REPO_DIR/.venv"
PYBIN=""
echo "==> Setting up Python dependencies"
if python3 -m venv "$VENV" >/dev/null 2>&1; then
    PYBIN="$VENV/bin/python"
    "$VENV/bin/pip" install --upgrade pip >/dev/null 2>&1 || true
    "$VENV/bin/pip" install -r "$REPO_DIR/requirements.txt"
    echo "    virtualenv ready at $VENV"
else
    echo "    'python3 -m venv' unavailable (install python3-venv for isolation)."
    echo "    Falling back to a user/system pip install."
    PYBIN="$(command -v python3)"
    if   python3 -m pip install --user -r "$REPO_DIR/requirements.txt" 2>/dev/null; then :
    elif python3 -m pip install -r "$REPO_DIR/requirements.txt" 2>/dev/null; then :
    else python3 -m pip install --break-system-packages -r "$REPO_DIR/requirements.txt"; fi
fi

# Record the interpreter the scheduled job should use.
printf '%s\n' "$PYBIN" > "$REPO_DIR/.python-path"

# --------------------------------------------------------------------------
# 3. Directories
# --------------------------------------------------------------------------
echo "==> Creating cache + intel directories"
priv_mkdir "$CACHE_DIR"
priv_mkdir "$INTEL_DIR"
# Make the cache AND the intel dir writable by whoever will run the daily job
# (the invoking user, not root, when installed via sudo). The fetcher writes
# the intel file via a temp file in the intel dir, so it needs write access there.
OWNER="${SUDO_USER:-$(id -un)}"
for d in "$CACHE_DIR" "$INTEL_DIR"; do
    if ! path_writable "$d"; then
        run_root chown -R "$OWNER" "$d" 2>/dev/null || true
    fi
done

# --------------------------------------------------------------------------
# 4. Install the Zeek policy package
# --------------------------------------------------------------------------
echo "==> Installing Zeek policy into $SITE_DIR/whoisfreaks-nrd"
priv_mkdir "$SITE_DIR/whoisfreaks-nrd"
priv_install "$REPO_DIR/zeek/whoisfreaks-nrd.zeek" "$SITE_DIR/whoisfreaks-nrd/whoisfreaks-nrd.zeek"
priv_install "$REPO_DIR/zeek/__load__.zeek"        "$SITE_DIR/whoisfreaks-nrd/__load__.zeek"

echo "==> Ensuring local.zeek loads the policy"
append_line "@load whoisfreaks-nrd" "$SITE_DIR/local.zeek"

# --------------------------------------------------------------------------
# 5. Seed an empty intel file so Zeek loads cleanly before the first fetch
# --------------------------------------------------------------------------
if [ ! -f "$INTEL_FILE" ]; then
    HEADER=$'#fields\tindicator\tindicator_type\tmeta.source\tmeta.desc\tmeta.url\tmeta.remove'
    if path_writable "$(dirname "$INTEL_FILE")"; then
        printf '%s\n' "$HEADER" > "$INTEL_FILE"
    else
        printf '%s\n' "$HEADER" | run_root tee "$INTEL_FILE" >/dev/null
    fi
    echo "    seeded empty intel file at $INTEL_FILE"
fi

# --------------------------------------------------------------------------
# 6. Generate .env with the DETECTED paths (only if it doesn't exist yet)
# --------------------------------------------------------------------------
if [ ! -f "$REPO_DIR/.env" ]; then
    cat > "$REPO_DIR/.env" <<ENV
# Generated by install.sh -- fill in WHOISFREAKS_API_KEY, then:
#   set -a; . ./.env; set +a
WHOISFREAKS_API_KEY=
NRD_BASE_URL=https://files.whoisfreaks.com/v3.1/download/domainer
NRD_WHOIS=false
NRD_RETENTION_DAYS=10
NRD_CACHE_DIR=$CACHE_DIR
NRD_OUTPUT_FILE=$INTEL_FILE
NRD_INTEL_SOURCE=WhoisFreaks-NRD
NRD_REQUEST_TIMEOUT=180
ENV
    echo "==> Wrote $REPO_DIR/.env with detected paths (API key still blank)"
fi

cat <<EOF

==> Done. Next steps:
  1. Edit $REPO_DIR/.env and set WHOISFREAKS_API_KEY
  2. set -a; . "$REPO_DIR/.env"; set +a
  3. $PYBIN scripts/verify_endpoint.py          # confirm the endpoint works
  4. $PYBIN src/fetch_nrd_feed.py --backfill     # first full-window fetch
  5. Reload Zeek:
       standalone -> restart Zeek once (intel auto-reloads thereafter)
       cluster    -> zeekctl deploy   (or: $PYBIN scripts/reload_zeek.py)
  6. Schedule the daily refresh -- see scheduler/ (cron, systemd, or Windows)

Matches appear in intel.log as note=WhoisFreaks_NRD::Domain_Hit.
EOF