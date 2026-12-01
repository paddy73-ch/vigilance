"""Which installed packages are actually in use? (read-only)

For the threat page a vulnerable package matters more when a running process has it loaded, and
most when that process listens on a network port. Per host (Debian/Ubuntu, dpkg):

* every file mapped by a running process (/proc/*/exe, /proc/*/maps) is looked up with
  ``dpkg-query -S`` - the owning packages are "running";
* processes with another root directory (Docker containers) are skipped: their files belong to the
  image, not to the host's dpkg database;
* ``ss -ltnup`` lists listening sockets with their process; the files those processes have mapped
  give the packages that are reachable over that port.

Reading other users' processes needs root. Without root (e.g. the node scanned as vigilance-scan) the
script runs the installed copy /usr/local/sbin/vigilance-exposure through `sudo -n` if a sudo rule
allows it; otherwise the result is marked partial and the threat page says "unbekannt".
"""

import logging
import json
import re
from pathlib import Path
from collections import defaultdict
from typing import Dict, List, Optional

from vigilance.discovery.guestfw import reduce_ruleset
from vigilance.discovery.ssh import get_ssh_pool

logger = logging.getLogger(__name__)

CHECK_TIMEOUT = 120

CHECK_FILE = Path(__file__).with_name("exposure_check.sh")
INSTALLED = "/usr/local/sbin/vigilance-exposure"
# Not root: use the installed copy via sudo if the host allows it, else run unprivileged (result "partial")
SUDO_PREFIX = (f'if [ "$(id -u)" != 0 ] && [ -x {INSTALLED} ] && sudo -n {INSTALLED} 2>/dev/null; then exit 0; fi\n')
SCRIPT = SUDO_PREFIX + CHECK_FILE.read_text()

_LOOPBACK = re.compile(r"^(127\.|\[::1\]|::1|localhost|\[::ffff:127\.)")


def _norm(path: str) -> str:
    path = path.strip()
    if path.endswith(" (deleted)"):
        path = path[:-10]
    return path[4:] if path.startswith("/usr/") else path


def _port(local: str) -> str:
    return local.rsplit(":", 1)[-1] if ":" in local else local


def parse_exposure(output: str) -> Optional[dict]:
    """Parse SCRIPT output into {root, running: [pkg], listening: {pkg: [{port, proto, local, process,
    loopback}]}}; {"supported": False} on hosts without dpkg; None on empty output."""
    if not output or "@uid" not in output:
        return None
    uid, owners, listen, netpaths = None, {}, [], defaultdict(set)
    nft_items: list = []
    nft_ok = False
    zoraxy = None
    for line in output.splitlines():
        if line.startswith("@uid "):
            uid = line[5:].strip()
        elif line.strip() == "@nodpkg":
            return {"supported": False}
        elif line.startswith("@listen "):
            parts = line.split(None, 4)
            if len(parts) >= 4:
                pid, net, local = parts[1], parts[2], parts[3]
                listen.append({"pid": pid, "proto": net, "local": local, "port": _port(local),
                               "process": parts[4].strip() if len(parts) > 4 else "",
                               "loopback": bool(_LOOPBACK.match(local))})
        elif line.startswith("@net "):
            parts = line.split(" ", 2)
            if len(parts) == 3:
                netpaths[parts[1]].add(_norm(parts[2]))
        elif line.strip() == "@nftok":
            nft_ok = True
        elif line.startswith("@nft "):
            try:
                nft_items += (json.loads(line[5:]) or {}).get("nftables") or []
            except ValueError:
                pass
        elif line.startswith("@zoraxy "):
            try:
                zoraxy = json.loads(line[8:])
            except ValueError:
                zoraxy = None
        elif line.startswith("@o "):
            pkgs, sep, path = line[3:].partition(": /")
            if not sep:
                continue
            names = {p.strip().split(":")[0] for p in pkgs.split(",") if p.strip()}
            owners.setdefault(_norm("/" + path), set()).update(names)
    guestfw = reduce_ruleset({"nftables": nft_items}) if nft_ok or nft_items else None
    running = sorted({p for names in owners.values() for p in names})
    listening: Dict[str, List[dict]] = defaultdict(list)
    for sock in listen:
        pkgs = set()
        for path in netpaths.get(sock["pid"], ()):
            pkgs |= owners.get(path, set())
        entry = {k: sock[k] for k in ("proto", "port", "local", "process", "loopback")}
        for pkg in pkgs:
            if entry not in listening[pkg]:
                listening[pkg].append(entry)
    return {"supported": True, "root": uid == "0", "running": running,
            "listening": {k: v for k, v in sorted(listening.items())}, "guestfw": guestfw, "zoraxy": zoraxy}


def package_exposure(exposure: Optional[dict], package: str) -> str:
    """network / local / running / idle / unknown for one binary package."""
    if not exposure or not exposure.get("supported") or not exposure.get("root"):
        return "unknown"
    socks = (exposure.get("listening") or {}).get(package)
    if socks:
        return "local" if all(s.get("loopback") for s in socks) else "network"
    return "running" if package in set(exposure.get("running") or ()) else "idle"


async def check_exposure(host: str, port: int, user: str, key_path: str, known_hosts: str) -> Optional[dict]:
    pool = get_ssh_pool()
    client = pool.get_client(host, port, user, key_path, known_hosts, CHECK_TIMEOUT)
    res = client.run_command(f"sh -s <<'VIGILANCE_EOF'\n{SCRIPT}\nVIGILANCE_EOF", timeout=CHECK_TIMEOUT)
    return parse_exposure(res.stdout or "")
