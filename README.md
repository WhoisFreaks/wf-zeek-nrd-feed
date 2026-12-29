# wf-zeek-nrd-feed

Feed the [WhoisFreaks](https://whoisfreaks.com) **Newly Registered Domains (NRD)** list into
[Zeek](https://zeek.org) / [Corelight](https://corelight.com) as a live intelligence source.
Any connection that touches a domain registered in the last *N* days — a DNS lookup, an HTTP
`Host` header, or a TLS SNI / X.509 certificate name — is flagged in `intel.log` with the
domain's first-seen date attached.

This is the network-traffic sibling of the WhoisFreaks DNS-layer integrations
(`wf-pihole-nrd-feed`, `wf-adguard-nrd-feed`, `wf-bind9-nrd-rpz`) and the IDS integration
(`wf-suricata-nrd-feed`). Same feed, same rolling-window design — different detection surface.

## Why newly registered domains matter

Most phishing kits and malware command-and-control (C2) infrastructure run on domains registered
days — sometimes hours — before first use. That's a detection window reputation feeds miss,
because a brand-new domain hasn't had time to earn a bad reputation yet. Watching for *any*
traffic to a newly registered domain turns "age" itself into a signal.

Zeek is a particularly good place to apply it: it sits passively on the wire and sees the domain
in DNS queries, HTTP host headers, **and TLS SNI / certificate names** — so this works even on
encrypted traffic, without decryption. An NRD hit isn't automatically malicious, but it's a
high-value pivot for hunting C2 beaconing and data exfiltration.

## How it works

```
WhoisFreaks NRD feed                     this repo                         Zeek / Corelight
────────────────────         ─────────────────────────────────         ────────────────────
files.whoisfreaks.com  ──►    fetch_nrd_feed.py (daily cron)     ──►    Intel framework
 /download/domainer/           • fetch only missing days                 • Intel::read_files
   gtld  + cctld                • per-day gzip cache                      • auto hot-reload
 (gzip, 1 domain/line)          • merge rolling window                    • matches DNS / HTTP
                                • write Zeek Intel file (atomic)            Host / TLS SNI / cert
                                                                          • notice + intel.log
```

1. **Fetch** — `src/fetch_nrd_feed.py` pulls yesterday's `gtld` and `cctld` files from
   `https://files.whoisfreaks.com/v3.1/download/domainer/{gtld,cctld}` (gzip, one domain per line).
   It only fetches days it doesn't already have cached, so a normal night is two API calls.
2. **Cache** — one gzip file per feed per day under `NRD_CACHE_DIR`. This is what makes the fetch
   incremental and lets the window slide cheaply.
3. **Merge** — every cached day inside the retention window is merged into one deduplicated set,
   each domain tagged with the **earliest** date it appeared (its "age").
4. **Write** — the merged set is written as a Zeek Intel file (tab-separated, `#fields` header,
   `Intel::DOMAIN` indicators) via an atomic replace. Domains that left the window since the last
   run are written once more with `meta.remove` set to `T`, so Zeek drops them from memory.
5. **Match** — `zeek/whoisfreaks-nrd.zeek` registers that file with `Intel::read_files`. Zeek
   watches the file and hot-reloads on change, then raises a `WhoisFreaks_NRD::Domain_Hit` notice
   on any hit, carrying the first-seen date in the message.

## Requirements

- Zeek 4.x+ (or a Corelight sensor) with the Intelligence Framework — stock in every build
- Python 3.9+
- A WhoisFreaks **Domainer subscription** and API key ([billing dashboard](https://whoisfreaks.com))

### Platform support

Runs anywhere Zeek runs — **Linux (any distro), macOS (Homebrew), and \*BSD**. Zeek's own
Windows build is experimental and can't capture from live interfaces without Npcap, so this
targets the Unix family in practice; Corelight sensors are Linux-based.

The Python is pure standard-library + `requests`, so it's OS- and distro-agnostic. `install.sh`
locates Zeek through `zeek-config` (works with package, Homebrew, source, and Corelight installs),
sets up a **virtualenv** (no `--break-system-packages` needed), and only uses `sudo` for paths that
aren't already writable — so a user-writable Homebrew prefix needs no root at all. If `zeek-config`
isn't on your `PATH`, pass the site dir explicitly: `ZEEK_SITE=/your/site/dir ./install.sh`.

## Prerequisite: install Zeek first

**`install.sh` does not install Zeek — it installs *this integration* onto an existing Zeek.**
It sets up the Python environment, the cache/intel directories, the policy, and wires `local.zeek`;
it deliberately leaves installing the Zeek engine to you, since that means touching system package
state and the right method varies (distro package, official binary repo, Docker, source, or a
Corelight appliance that already has it).

So before running anything below, make sure Zeek is installed and on your `PATH`:

```bash
zeek --version        # should print a version. If "command not found", install Zeek first.
```

Get Zeek from the official sources:

- **Download page:** https://zeek.org/get-zeek/
- **Install guide (all platforms):** https://docs.zeek.org/en/current/install.html
- **Linux binary packages (openSUSE Build Service):** https://github.com/zeek/zeek/wiki/Binary-Packages

For example, the official binary-package install on Debian/Ubuntu (replace `24.04` with your
version) — see the install guide above for macOS/Homebrew, BSD, and Docker:

```bash
. /etc/os-release
REPO="https://download.opensuse.org/repositories/security:/zeek/xUbuntu_${VERSION_ID}"
echo "deb ${REPO}/ /" | sudo tee /etc/apt/sources.list.d/security:zeek.list
curl -fsSL "${REPO}/Release.key" | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null
sudo apt update && sudo apt install -y zeek
```

> Note: `/opt/zeek/bin` is **not** added to `PATH` automatically. Add it so `install.sh` can find
> `zeek-config` and detect your real site directory:
> ```bash
> echo 'export PATH=/opt/zeek/bin:$PATH' >> ~/.bashrc && source ~/.bashrc
> ```

## Install

```bash
git clone https://github.com/WhoisFreaks/wf-zeek-nrd-feed.git
cd wf-zeek-nrd-feed
./install.sh                     # venv + deps, dirs, Zeek policy, wires local.zeek,
                                 # and writes a .env pre-filled with detected paths

# install.sh prints the exact commands with the right interpreter path. In short:
$EDITOR .env                     # set WHOISFREAKS_API_KEY (paths are already filled in)
set -a; . ./.env; set +a

.venv/bin/python scripts/verify_endpoint.py       # confirm the endpoint works with your key
.venv/bin/python src/fetch_nrd_feed.py --backfill  # first full-window fetch
```

(If your system couldn't create a virtualenv, `install.sh` falls back to a user/system pip
install and records whichever interpreter it used in `.python-path`; use `python3` in place of
`.venv/bin/python` above.)

### Point Zeek at an interface and deploy

Zeek won't inspect any traffic until it's told which interface to monitor — this is Zeek's own
setup, not part of the feed, but it's the step that actually turns detection on, so don't skip it.

```bash
ip -br link                                 # find your capture interface (e.g. eth0, wlp0s20f3)
sudo nano /opt/zeek/etc/node.cfg            # under [zeek], set: interface=<your-iface>
                                            # (prefix is usually /opt/zeek; use your editor of choice)
```

Then load it:

- **Managed (zeekctl / cluster / Corelight):**
  ```bash
  sudo /opt/zeek/bin/zeekctl deploy         # installs config + intel, (re)starts capture
  sudo /opt/zeek/bin/zeekctl status         # node should read "running"
  ```
  After this first deploy no more restarts are needed, on a single sensor or on a cluster: Zeek
  hot-reloads the file after each fetch.

- **Standalone (no zeekctl):** just run Zeek on the interface with the policy loaded:
  ```bash
  sudo /opt/zeek/bin/zeek -i <your-iface> whoisfreaks-nrd
  ```

Confirm the intel loaded. A `zeekctl`-managed node writes live logs to its spool
(`/opt/zeek/spool/zeek/`), not `logs/current`, so check there (a large feed takes a few seconds):

```bash
# find the running node's log dir, then look for load errors:
R=/opt/zeek/spool/zeek/reporter.log
[ -f "$R" ] || R=/opt/zeek/logs/current/reporter.log     # standalone `zeek -i` layout
sudo grep -i "whoisfreaks-nrd.intel" "$R" && echo "^ intel errors above" || echo "no intel errors — loaded"
# and confirm the policy itself is loaded:
sudo grep -i whoisfreaks /opt/zeek/spool/zeek/loaded_scripts.log
```

Matches then accumulate in `intel.log`, and `WhoisFreaks_NRD::Domain_Hit` in `notice.log`, as your
network generates DNS / TLS / HTTP traffic to newly registered domains.

Then install the daily refresh — cron, systemd, or Windows Task, see `scheduler/`.

### Updating an existing install

After `git pull`, run `./install.sh` again and restart Zeek (`sudo /opt/zeek/bin/zeekctl deploy`), so
that Zeek loads the matching policy script. Your `.env` is kept, including its `NRD_RETENTION_DAYS`.

## Confirm the endpoint before you rely on it

`NRD_BASE_URL` defaults to `https://files.whoisfreaks.com/v3.1/download/domainer`, verified against
WhoisFreaks' file-download service and the shared `/download/domainer/{gtld,cctld}` shape. The exact
path can vary by subscription tier, so `scripts/verify_endpoint.py` hits the real endpoint with your
key and prints what came back. Run it once before trusting the scheduled pipeline.

> The fetcher always requests **yesterday's** date — WhoisFreaks publishes the previous day's
> registrations after consolidation (ccTLD ~03:00 UTC, gTLD ~17:00 UTC). Requesting today's date
> returns empty or 404.

## Configuration

Everything is environment-driven (`.env`). Names match the sibling repos.

| Variable | Default | Meaning |
|---|---|---|
| `WHOISFREAKS_API_KEY` | *(required)* | Your API key. Never commit it. |
| `NRD_BASE_URL` | `https://files.whoisfreaks.com/v3.1/download/domainer` | Feed base URL. |
| `NRD_WHOIS` | `false` | `false` = domains-only list (what we need); `true` = WHOIS-enriched. |
| `NRD_RETENTION_DAYS` | `10` | Days of NRD history kept in the live intel file. |
| `NRD_CACHE_DIR` | `/var/lib/wf-zeek-nrd/cache` | Per-day feed cache. |
| `NRD_OUTPUT_FILE` | `/opt/zeek/share/zeek/site/intel/whoisfreaks-nrd.intel` | The Zeek Intel file. |
| `NRD_INTEL_SOURCE` | `WhoisFreaks-NRD` | `meta.source` in each row; must match `nrd_source` in the Zeek script. |
| `NRD_REQUEST_TIMEOUT` | `180` | Per-request HTTP timeout (seconds). |

## Tuning the window (read this before going to production)

WhoisFreaks publishes roughly **550,000 domains per day**. The Intel framework holds every
indicator in memory, so the retention window is a direct RAM tradeoff on the Zeek side:

| Window | Domains | Standalone sensor | Cluster manager | Each cluster worker |
|---|---|---|---|---|
| 7 days | 3.9M | 5 GB | 5 GB | 3 GB |
| 10 days (default) | 5.5M | 7 GB | 7 GB | 4 GB |
| 14 days | 7.7M | 9 GB | 10 GB | 6 GB |
| 30 days | 16.6M | 20 GB | 20 GB | 12 GB |

The 10-day row was measured at full size, with 5.5 million generated domains on Zeek 9.0.2, on a
standalone sensor and on a cluster with two workers. The other rows are scaled from it: 1.2 GB for every
million domains on a standalone sensor or a cluster's manager. Memory rises at the first daily refresh
and then stays level, and the table gives the higher figure. A worker normally needs only about 1 GB for
10 days. The table shows its peak, when it reconnects by itself and Zeek sends it a full copy.

If a sensor is memory-constrained, shorten `NRD_RETENTION_DAYS`, or drop `cctld` from
`config.TLD_SETS` to run gTLD-only. On a cluster the manager holds the full intel store and every
worker holds the list of domains, so size both.

### Clusters

Zeek's Intel framework sends every indicator to the workers separately, and with ZeroMQ (the default
since Zeek 8.1) large feeds lose domains on the way. `zeek/whoisfreaks-nrd-cluster.zeek` sends our
domains in batches instead, checks each worker's count about 30 seconds later and sends the list again
if something is missing. After a restart, workers need a few minutes to get the whole feed. It
works on Zeek 8.0 and newer, and `reporter.log` says so if a worker stays incomplete.

## What a hit looks like

Matches land in `intel.log`, and the policy also raises a notice:

```
note:      WhoisFreaks_NRD::Domain_Hit
msg:       Traffic to WhoisFreaks NRD login-yourbank-secure.com (NRD first seen 2026-07-14),
           observed in DNS::IN_REQUEST
sub:       login-yourbank-secure.com
```

Route the notice wherever your other Zeek notices go (email, Slack, SIEM) via `Notice::policy`.

## Layout

```
src/config.py              env-driven config (retention, paths, endpoint)
src/cache_manager.py       per-day gzip cache: save / load / merge(first-seen) / expire
src/fetch_nrd_feed.py      orchestrates cache sync + writes the Zeek Intel file  [--backfill]
zeek/whoisfreaks-nrd.zeek  loads the intel file, sends 'seen' data, raises the notice
zeek/whoisfreaks-nrd-cluster.zeek  sends the feed to cluster workers in batches and checks it
zeek/__load__.zeek         package entry point (@load whoisfreaks-nrd)
scripts/verify_endpoint.py one-shot check that NRD_BASE_URL + key work for your tier
scheduler/cron/            daily refresh wrapper (self-locating, venv-aware) + crontab example
scheduler/systemd/         systemd service + timer (modern Linux alternative to cron)
scheduler/windows/         Windows Scheduled Task (fetcher-only dev/lab; Zeek itself isn't Windows)
install.sh                 portable one-command setup (zeek-config detection, venv, smart sudo)
```

## Notes

- The Zeek policy was written against the documented Intel framework API. Parse-check it in your
  own environment with `zeek -a zeek/whoisfreaks-nrd.zeek` after install.
- NRD is a *signal*, not a verdict. Expect legitimate new domains (product launches, CDNs) in the
  hits — treat a match as a hunting pivot, and whitelist or suppress noisy domains via
  `Notice::policy`. It's most useful combined with other signal (beacon periodicity, a domain only
  one host talks to, or a first-seen date within a day or two of the traffic).

## License

MIT — see [LICENSE](LICENSE).