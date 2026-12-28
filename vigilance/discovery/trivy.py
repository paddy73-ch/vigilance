"""Known vulnerabilities inside Docker images, found with Trivy (off by default).

Vigilance's package scan sees only the host's own packages. Libraries and OS packages baked into a Docker image
are invisible to it. With ``discovery.trivy.enabled`` Vigilance runs Trivy on the Docker host, as a container
(``docker run`` with the Docker socket), for each image a running container uses, and keeps a summary per image.
Needs root on the host and internet access there (Trivy image, vulnerability database). The database is cached
in the Docker volume ``vigilance-trivy-cache``. The Docker socket gives that container full control of the
host's Docker, which root over SSH has anyway. Results are reused for ``INTERVAL`` seconds per host.
"""

import asyncio
import json
import logging
import re
import shlex
import time
from typing import Dict, List, Optional, Tuple

from vigilance.discovery.ssh import get_ssh_pool

logger = logging.getLogger(__name__)

DEFAULT_IMAGE = "ghcr.io/aquasecurity/trivy:0.65.0"
INTERVAL = 24 * 3600
TIMEOUT = 600
HOST_BUDGET = 1200  # seconds for all images of one host
MAX_IMAGES = 20
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@\-]{0,254}$")

_cache: Dict[str, Tuple[float, dict]] = {}


def parse_report(output: str, top: int = 5) -> Optional[dict]:
    """Summarize ``trivy image --format json``: counts per severity, how many have a fix, the worst entries."""
    try:
        data = json.loads(output)
    except (ValueError, TypeError):
        return None
    counts = {s: 0 for s in SEVERITIES}
    fixable = 0
    seen, rows = set(), []
    for res in data.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            vid, pkg = v.get("VulnerabilityID", ""), v.get("PkgName", "")
            if (vid, pkg) in seen:
                continue
            seen.add((vid, pkg))
            sev = v.get("Severity") if v.get("Severity") in counts else "UNKNOWN"
            counts[sev] += 1
            fix = v.get("FixedVersion") or ""
            fixable += bool(fix)
            rows.append({"id": vid, "severity": sev, "package": pkg, "installed": v.get("InstalledVersion", ""),
                         "fixed": fix})
    rows.sort(key=lambda r: (SEVERITIES.index(r["severity"]), not r["fixed"], r["id"]))
    meta = data.get("Metadata") or {}
    return {"counts": counts, "total": len(rows), "fixable": fixable, "top": rows[:top],
            "os": ((meta.get("OS") or {}).get("Family") or "") + " " + ((meta.get("OS") or {}).get("Name") or "")}


def command(trivy_image: str, ref: str, seconds: int = TIMEOUT) -> str:
    """The remote command; ``timeout`` ends the docker client (and with it the container) on the host itself,
    so nothing keeps running there when the SSH side gives up."""
    return (f"timeout {int(seconds)} docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v vigilance-trivy-cache:/root/.cache/ "
            f"{shlex.quote(trivy_image)} image --quiet --format json --scanners vuln --timeout 5m "
            f"{shlex.quote(ref)}")


def _run(host: str, port: int, user: str, key_path: str, known_hosts: str, trivy_image: str, refs: List[str]) -> dict:
    client = get_ssh_pool().get_client(host, port, user, key_path, known_hosts, TIMEOUT)
    deadline = time.monotonic() + HOST_BUDGET
    images: Dict[str, dict] = {}
    for ref in refs:
        left = int(deadline - time.monotonic())
        if left < 30:
            images[ref] = {"error": "nicht geprüft: Zeitbudget des Hosts aufgebraucht"}
            continue
        secs = min(TIMEOUT, left)
        res = client.run_command(command(trivy_image, ref, secs), timeout=secs + 15)
        if not res.success:
            err = (res.stderr or "").strip().splitlines()
            images[ref] = {"error": (err[-1] if err else "Trivy lieferte keinen Bericht")[:200]}
            if res.exit_code == -1:  # SSH timeout or lost connection: leave the remaining images alone
                deadline = 0
            continue
        rep = parse_report(res.stdout or "")
        images[ref] = rep if rep is not None else {"error": "Trivy-Bericht nicht lesbar"}
    return {"scanned_at": int(time.time()), "images": images}


async def scan_images(host: str, port: int, user: str, key_path: str, known_hosts: str,
                      used: List[str], trivy_image: str = DEFAULT_IMAGE, force: bool = False) -> Optional[dict]:
    """Trivy summary for the images in use on a host, or None when there is nothing to scan."""
    wanted = sorted({r for r in used if r})
    refs = [r for r in wanted if REF_RE.match(r) and not r.startswith("sha256:")]
    skipped = [r for r in wanted if r not in refs] + refs[MAX_IMAGES:]
    refs = refs[:MAX_IMAGES]
    if not refs and not skipped:
        return None
    if not refs:
        return {"scanned_at": int(time.time()), "images": {}, "skipped": skipped}
    hit = _cache.get(host)
    if hit and not force and time.time() - hit[0] < INTERVAL and set(hit[1]["images"]) == set(refs) \
            and hit[1].get("skipped") == skipped:
        return hit[1]
    try:
        out = await asyncio.to_thread(_run, host, port, user, key_path, known_hosts, trivy_image, refs)
    except Exception as exc:
        logger.warning("Trivy scan on %s failed: %s", host, exc)
        return None
    out["skipped"] = skipped
    _cache[host] = (time.time(), out)
    return out
