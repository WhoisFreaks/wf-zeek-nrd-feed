#!/usr/bin/env python3
"""
reload_zeek.py -- make Zeek pick up the freshly written intel file.

On a STANDALONE sensor you usually don't need this: Zeek's input framework
watches files registered with Intel::read_files and hot-reloads them when they
change on disk, so rewriting the intel file is enough.

On a CLUSTER (zeekctl) the manager hot-reloads the file too, but it sends the
changes to the workers in one burst, and Zeek drops messages when its queue is
full. A restart gives every worker the complete list. This script tries, in
order:

    1. `zeekctl deploy`   -- cluster: re-pushes config + intel to all workers
    2. `zeek -C ... -e`   -- (skipped; deploy is the supported path)

If zeekctl isn't found it exits 0 with a note, since on standalone the reload
already happened implicitly. For Corelight, use the sensor's own config-push
mechanism instead.
"""
from __future__ import annotations

import os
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


def main() -> int:
    zeekctl = find_zeekctl()
    if not zeekctl:
        print("zeekctl not found -- assuming standalone sensor with intel "
              "auto-reload; nothing to do.")
        return 0

    # `zeekctl deploy` installs the current config (including intel files) and
    # restarts as needed across the cluster. It's the supported reload path.
    rc = run([zeekctl, "deploy"])
    if rc != 0:
        print(f"zeekctl deploy exited {rc}", file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main())