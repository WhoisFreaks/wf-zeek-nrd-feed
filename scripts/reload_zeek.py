#!/usr/bin/env python3
"""
reload_zeek.py -- make Zeek pick up the freshly written intel file.

On a STANDALONE sensor nothing needs to happen, with or without zeekctl: Zeek
watches files registered with Intel::read_files and hot-reloads them, and it
drops the domains marked with meta.remove=T. A restart would only leave a short
gap in the monitoring, so this script skips it.

On a CLUSTER (zeekctl) the manager hot-reloads the file too, but it sends the
changes to the workers in one burst, and Zeek drops messages when its queue is
full. A restart sends the workers the list again, so this script runs
`zeekctl deploy`. It also does that when it can't tell which setup it is on.
Large lists can still arrive incomplete, see "Known limit" in README.md.

If zeekctl isn't found it exits 0 with a note. For Corelight, use the sensor's own config-push
mechanism instead.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys


def run(cmd: list[str]) -> int:
    print("+ " + " ".join(cmd))
    return subprocess.call(cmd)


# cron and systemd run with a short PATH that leaves out /opt/zeek/bin, so also
# look in the prefixes install.sh knows about.
ZEEK_PREFIXES = (
    "/opt/zeek", "/usr/local", "/usr", "/opt/homebrew", "/usr/local/zeek", "/opt/corelight",
)


def find_zeekctl() -> str | None:
    search = [os.environ.get("PATH", os.defpath), *(f"{p}/bin" for p in ZEEK_PREFIXES)]
    return shutil.which("zeekctl", path=os.pathsep.join(search))


def is_standalone(zeekctl: str) -> bool:
    """True only if zeekctl lists its nodes and every one of them is standalone."""
    result = subprocess.run([zeekctl, "nodes"], capture_output=True, text=True)
    types = re.findall(r"(?:^|\s)type=(\S+)", result.stdout)
    return result.returncode == 0 and bool(types) and set(types) == {"standalone"}


def main() -> int:
    zeekctl = find_zeekctl()
    if not zeekctl:
        print("zeekctl not found -- assuming standalone sensor with intel "
              "auto-reload; nothing to do.")
        return 0

    if is_standalone(zeekctl):
        print("standalone sensor -- Zeek reloads the intel file on its own; "
              "no restart needed.")
        return 0

    # `zeekctl deploy` installs the current config (including intel files) and
    # restarts as needed across the cluster. It's the supported reload path.
    rc = run([zeekctl, "deploy"])
    if rc != 0:
        print(f"zeekctl deploy exited {rc}", file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main())