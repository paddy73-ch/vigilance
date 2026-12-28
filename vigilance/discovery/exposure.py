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
from datetime import datetime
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
    sshd: Dict[str, str] = {}
    docker: Optional[dict] = None
    unattended: Dict[str, str] = {}
    restart: dict = {"reboot": False, "packages": [], "kernel": None, "stale": []}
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
        elif line.startswith("@sshd "):
            parts = line.split()
            if len(parts) >= 3:
                sshd[parts[1].lower()] = parts[2].lower()
        elif line.strip() == "@dockerok":
            docker = {"used": [], "images": []}
        elif line.startswith("@dused ") and docker is not None:
            docker["used"].append(line[7:].strip())
        elif line.startswith("@dimg ") and docker is not None:
            parts = line[6:].rstrip("\n").split("\t")
            if len(parts) >= 4:
                docker["images"].append({"repository": parts[0], "tag": parts[1], "id": parts[2], "created": parts[3]})
        elif line.startswith("@unattended "):
            parts = line.split()
            if len(parts) >= 2:
                unattended[parts[1]] = parts[2] if len(parts) > 2 else ""
        elif line.strip() == "@reboot yes":
            restart["reboot"] = True
        elif line.startswith("@rebootpkg "):
            restart["packages"].append(line[11:].strip())
        elif line.startswith("@kernel "):
            parts = line.split()
            if len(parts) == 3 and parts[1] != parts[2]:
                restart["kernel"] = {"running": parts[1], "installed": parts[2]}
        elif line.startswith("@stale "):
            parts = line.split(None, 2)
            name = parts[2].strip() if len(parts) > 2 else ""
            if name and name not in restart["stale"]:
                restart["stale"].append(name)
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
            "listening": {k: v for k, v in sorted(listening.items())}, "guestfw": guestfw, "zoraxy": zoraxy,
            "sshd": sshd or None, "restart": restart,
            "unattended": unattended or None, "docker": docker}


# Login settings of the SSH server that let someone in without a key. PermitRootLogin only counts as
# "yes": "prohibit-password"/"without-password" (key only, Debian's default) and "forced-commands-only" are fine.
SSHD_WEAK = {
    "passwordauthentication": ("yes", "Anmeldung mit Passwort erlaubt (PasswordAuthentication yes)"),
    "kbdinteractiveauthentication": ("yes", "Anmeldung per Tastatur-Abfrage erlaubt, über PAM praktisch ein Passwort (KbdInteractiveAuthentication yes)"),
    "permitrootlogin": ("yes", "root darf sich mit Passwort anmelden (PermitRootLogin yes)"),
    "permitemptypasswords": ("yes", "leere Passwörter erlaubt (PermitEmptyPasswords yes)"),
}


def sshd_weaknesses(exposure: Optional[dict]) -> Optional[List[dict]]:
    """Weak SSH login settings of a host, [] when none; None when unknown (no scan with root, no sshd)."""
    cfg = (exposure or {}).get("sshd")
    if not cfg:
        return None
    out = []
    for key, (bad, text) in SSHD_WEAK.items():
        if cfg.get(key) == bad:
            if key == "kbdinteractiveauthentication" and cfg.get("usepam") == "no":
                continue  # without PAM keyboard-interactive has no password backend in OpenSSH on Debian
            out.append({"key": key, "value": cfg[key], "text": text})
    return out


def restart_needed(exposure: Optional[dict], host_type: Optional[str] = None) -> Optional[dict]:
    """What a host still needs before its updates protect it: {reboot, packages, kernel, stale, services}.

    None when unknown (not scanned with root, no dpkg, older scan). ``reboot`` is true when the package system
    asks for one, or when a newer kernel than the running one is installed (not for containers: they run the
    host's kernel). ``stale`` lists processes that still use replaced libraries; restarting them is enough.
    """
    if not exposure or not exposure.get("supported") or not exposure.get("root") or "restart" not in exposure:
        return None
    r = exposure["restart"]
    kernel = None if host_type == "lxc" else r.get("kernel")
    reboot = bool(r.get("reboot") and host_type != "lxc") or bool(kernel)
    stale = sorted(r.get("stale") or [])
    if not reboot and not stale:
        return {"reboot": False, "packages": [], "kernel": None, "stale": []}
    return {"reboot": reboot, "packages": list(r.get("packages") or []), "kernel": kernel, "stale": stale}


def auto_updates(exposure: Optional[dict]) -> Optional[dict]:
    """Automatic security updates of a host: {installed, enabled, vigilance}; None when unknown."""
    u = (exposure or {}).get("unattended")
    if not u or not exposure.get("root"):
        return None
    enabled = u.get("periodic", "").strip() not in ("", "0")
    return {"installed": u.get("installed") is not None and "missing" not in u, "enabled": enabled and "missing" not in u,
            "vigilance": u.get("vigilance") == "yes"}


IMAGE_OLD_DAYS = 180


def docker_images(exposure: Optional[dict], now: Optional[datetime] = None) -> Optional[dict]:
    """Docker images of a host: age, whether a running container uses them, unpinned tags. None when the host
    has no readable Docker (or was scanned without root)."""
    d = (exposure or {}).get("docker")
    if not d or not exposure.get("root"):
        return None
    now = now or datetime.utcnow()
    used = set(d.get("used") or [])
    rows = []
    for img in d.get("images") or []:
        repo, tag, iid = img.get("repository", ""), img.get("tag", ""), img.get("id", "")
        dangling = repo == "<none>"
        ref = f"{repo}:{tag}"
        in_use = bool(ref in used or (tag == "latest" and repo in used) or iid in used
                      or any(u == iid[:12] or iid.endswith(u) or iid.removeprefix("sha256:").startswith(u) for u in used if len(u) >= 12))
        try:
            age = (now - datetime.strptime(img.get("created", "")[:19], "%Y-%m-%d %H:%M:%S")).days
        except ValueError:
            age = None
        rows.append({"name": "(ohne Name)" if dangling else ref, "used": in_use, "age_days": age,
                     "old": age is not None and age > IMAGE_OLD_DAYS, "unpinned": tag in ("latest", "")
                     and not dangling})
    rows.sort(key=lambda r: (not r["used"], -(r["age_days"] or 0)))
    return {"images": rows, "old_used": sum(1 for r in rows if r["used"] and r["old"]),
            "unpinned_used": sum(1 for r in rows if r["used"] and r["unpinned"])}


def attach_trivy(rows: dict, trivy: Optional[dict]) -> dict:
    """Add the Trivy summary (``discovery.trivy``) to the image rows it belongs to. The totals count every
    report, also those that match no row (they get a row of their own); references Trivy did not check
    (bare image IDs, more than MAX_IMAGES) are counted as ``skipped``."""
    if not trivy or not (trivy.get("images") or trivy.get("skipped")):
        return rows
    by_ref = dict(trivy.get("images") or {})
    left = set(by_ref)
    for r in rows["images"]:
        name = r["name"]
        key = name if name in by_ref else (name[:-7] if name.endswith(":latest") and name[:-7] in by_ref else None)
        if key is not None:
            r["trivy"] = by_ref[key]
            left.discard(key)
    for key in sorted(left):  # a report without a matching row: still show it
        rows["images"].append({"name": key, "used": True, "age_days": None, "old": False, "unpinned": False,
                               "trivy": by_ref[key]})
    crit = high = errors = 0
    for rep in by_ref.values():
        if rep.get("error"):
            errors += 1
        else:
            crit += rep["counts"].get("CRITICAL", 0)
            high += rep["counts"].get("HIGH", 0)
    rows["trivy"] = {"scanned_at": trivy.get("scanned_at"), "critical": crit, "high": high, "errors": errors,
                     "skipped": len(trivy.get("skipped") or [])}
    return rows


def sshd_listening(exposure: Optional[dict]) -> bool:
    """Does an SSH server listen on a non-loopback address (sshd process, or anything on port 22)?"""
    for lst in ((exposure or {}).get("listening") or {}).values():
        for s in lst:
            if s.get("loopback"):
                continue
            if (s.get("process") or "") in ("sshd", "sshd-session", "systemd") and str(s.get("port")) == "22":
                return True
            if (s.get("process") or "") == "sshd":
                return True
    return False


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
