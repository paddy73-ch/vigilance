"""Vulnerabilities in the Docker images that run on a host, with Trivy (opt-in: ``VIGILANCE_TRIVY_ENABLED=true``).

After a scan, for every container or VM whose running containers use images, Vigilance starts the Trivy image
(``ghcr.io/aquasecurity/trivy``, pinned, see ``TRIVY_IMAGE``) once through ``docker run`` on that host, read-only against the Docker socket, and
scans only the images a running container uses (not the unused ones). Trivy keeps its vulnerability database in the
Docker volume ``vigilance-trivy-cache``; the first run downloads it from the internet. A host is scanned again
after 24 hours or when its set of running images changes. Findings are not part of the finding lists,
notifications or counts: the result is stored in ``trivy.state`` and shown on the host page under "Docker-Images".
"""

import asyncio
import json
import time
import logging
import re
import shlex
from datetime import datetime, timedelta
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

STATE_KEY = "trivy.state"
# Pinned by tag AND digest on purpose: in March 2026 the Trivy releases 0.69.4 to 0.69.6 and the "latest" tag were
# briefly replaced by malicious builds (GHSA-69fq-xp46-6x23, CVE-2026-33634). Aqua names 0.69.3 as safe and says
# images referenced by digest were not affected. This container gets the Docker socket of the host, so it must
# never follow a moving tag. Raise the version only after reading Aqua's advisories; the vulnerability database
# is downloaded separately and stays current without a new image.
TRIVY_IMAGE = "ghcr.io/aquasecurity/trivy:0.69.3@sha256:bcc376de8d77cfe086a917230e818dc9f8528e3c852f7b1aff648949b6258d1c"
CACHE_VOLUME = "vigilance-trivy-cache"
SEVERITIES = ("CRITICAL", "HIGH")
RESCAN_AFTER = timedelta(hours=24)
HOST_TIMEOUT = 1200
OUTPUT_CAP = 3_000_000
TOP = 15
_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$")


def scan_refs(exposure: Optional[dict]) -> List[str]:
    """Images used by running containers that are safe to pass on a command line."""
    d = (exposure or {}).get("docker") or {}
    if not exposure.get("root"):
        return []
    return sorted({r for r in d.get("used") or [] if _REF_RE.match(r or "")})


# Compact JSON built by Trivy itself (Go template): only what summarize() needs. The full report of big images
# (Home Assistant, ESPHome) is many MB and was cut off by OUTPUT_CAP, which made it unreadable.
_TPL = ('{"Results":[{{range $i,$r := .}}{{if $i}},{{end}}{"Vulnerabilities":[{{range $j,$v := $r.Vulnerabilities}}'
        '{{if $j}},{{end}}{"VulnerabilityID":{{printf "%q" $v.VulnerabilityID}},"PkgName":{{printf "%q" $v.PkgName}},'
        '"InstalledVersion":{{printf "%q" $v.InstalledVersion}},"FixedVersion":{{printf "%q" $v.FixedVersion}},'
        '"Severity":{{printf "%q" $v.Severity}}}{{end}}]}{{end}}]}')


def build_script(refs: List[str]) -> str:
    imgs = " ".join(shlex.quote(r) for r in refs)
    return f"""docker info >/dev/null 2>&1 || {{ echo "@nodocker"; exit 0; }}
for img in {imgs}; do
  echo "@image $img"
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v {CACHE_VOLUME}:/root/.cache/trivy \\
    {TRIVY_IMAGE} image --quiet --skip-version-check --scanners vuln --severity {",".join(SEVERITIES)} \\
    --format template --template '{_TPL}' "$img" 2>/dev/null | tr -d '\\n' | head -c {OUTPUT_CAP}
  echo
done
"""


def parse_output(output: str) -> Dict[str, dict]:
    """{image: {"counts": {severity: n}, "top": [...], "error": str|None}} from the script's output."""
    result: Dict[str, dict] = {}
    cur: Optional[str] = None
    for line in (output or "").splitlines():
        if line.startswith("@image "):
            cur = line[7:].strip()
            result[cur] = {"counts": {}, "top": [], "error": "Keine Antwort von Trivy"}
        elif cur and line.strip() and not line.startswith("@"):
            try:
                result[cur] = summarize(json.loads(line))
            except ValueError:
                result[cur] = {"counts": {}, "top": [], "error": "Antwort von Trivy nicht lesbar"}
            cur = None
    return result


def summarize(report: dict) -> dict:
    seen, vulns = set(), []
    for res in report.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            key = (v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"))
            if key in seen:
                continue
            seen.add(key)
            vulns.append({"id": v.get("VulnerabilityID"), "package": v.get("PkgName"),
                          "installed": v.get("InstalledVersion"), "fixed": v.get("FixedVersion") or None,
                          "severity": v.get("Severity")})
    counts = {s: sum(1 for v in vulns if v["severity"] == s) for s in SEVERITIES}
    order = {s: i for i, s in enumerate(SEVERITIES)}
    vulns.sort(key=lambda v: (order.get(v["severity"], 9), v["fixed"] is None, v["id"] or ""))
    fixable = {s: sum(1 for v in vulns if v["severity"] == s and v["fixed"]) for s in SEVERITIES}
    return {"counts": counts, "fixable": fixable, "top": vulns[:TOP], "error": None,
            "os": ((report.get("Metadata") or {}).get("OS") or {}).get("Family")}


def host_allowed(name: str, allowed: str) -> bool:
    """``VIGILANCE_TRIVY_HOSTS``: empty allows every host, otherwise only the listed names (case-insensitive)."""
    names = {n.strip().lower() for n in (allowed or "").split(",") if n.strip()}
    return not names or (name or "").strip().lower() in names


def needs_scan(prev: Optional[dict], refs: List[str], now: datetime) -> bool:
    if not refs:
        return False
    if not prev or prev.get("refs") != refs:
        return True
    try:
        return now - datetime.fromisoformat(prev["checked_at"].rstrip("Z")) > RESCAN_AFTER
    except (KeyError, ValueError, AttributeError):
        return True


def match_image(results: Optional[Dict[str, dict]], name: str, repo: str, tag: str, image_id: str) -> Optional[dict]:
    """The Trivy result of a listed image, whichever way the running container named it."""
    for ref, res in (results or {}).items():
        if ref == name or (tag == "latest" and ref == repo) or (len(ref) >= 12 and image_id.removeprefix("sha256:").startswith(ref)):
            return res
    return None


def _run(target: dict, script: str, timeout: int = HOST_TIMEOUT):
    from vigilance.discovery.ssh import get_ssh_pool
    client = get_ssh_pool().get_client(target["host"], target["port"], target["user"], target["key_path"],
                                       target["known_hosts"], HOST_TIMEOUT)
    return client.run_command(f"sh -s <<'VIGILANCE_EOF'\n{script}\nVIGILANCE_EOF", timeout=timeout)


async def _scan_host(target: dict, name: str, refs: List[str]) -> Dict[str, dict]:
    """One SSH call per image, so the scan progress can name the image that is being checked."""
    from vigilance.core import progress
    images: Dict[str, dict] = {}
    deadline = time.monotonic() + HOST_TIMEOUT
    for i, ref in enumerate(refs, 1):
        progress.set_detail("trivy", f"{name}: Image {i} von {len(refs)} ({ref})")
        t_img = time.monotonic()
        left = int(deadline - time.monotonic())
        if left <= 0:
            images[ref] = {"counts": {}, "top": [], "error": "Zeitbudget für diesen Host aufgebraucht"}
            continue
        res = await asyncio.to_thread(_run, target, build_script([ref]), left)
        got = parse_output(res.stdout or "")
        if not got:
            if i == 1 and "@nodocker" in (res.stdout or ""):
                raise RuntimeError("Docker nicht erreichbar")
            got = {ref: {"counts": {}, "top": [], "error": ((res.stderr or "keine Ausgabe")[:100])}}
        images.update(got)
        for r, v in got.items():
            c = v.get("counts") or {}
            logger.info("Trivy %s: %s -> %s (%.1f s)", name, r,
                        v["error"] if v.get("error") else f"{c.get('CRITICAL', 0)} kritisch, {c.get('HIGH', 0)} hoch",
                        time.monotonic() - t_img)
    progress.set_detail("trivy", None)
    if not images:
        raise RuntimeError("keine Ausgabe")
    return images


async def refresh(db, now: Optional[datetime] = None, force: bool = False) -> dict:
    """Scan the running Docker images of every host that is due (all allowed hosts if ``force``); returns the stored state."""
    from sqlalchemy import select
    from vigilance.config import settings
    from vigilance.database import crud
    from vigilance.database.models import Inventory
    if not settings.trivy_enabled:
        return {"enabled": False}
    from vigilance.actions.runner import _ssh_target
    now = now or datetime.utcnow()
    raw = await crud.get_setting(db, STATE_KEY)
    try:
        state = json.loads(raw) if raw else {}
    except ValueError:
        state = {}
    hosts = (await db.execute(select(Inventory).where(Inventory.type.in_(["lxc", "qemu"]),
                                                      Inventory.status == "running"))).scalars().all()
    live = {str(h.id) for h in hosts}
    for k in [k for k in state if k not in live]:
        del state[k]
    for inv in hosts:
        try:
            ex = (json.loads(inv.removal_check or "{}") or {}).get("exposure") or {}
        except ValueError:
            continue
        refs = scan_refs(ex) if host_allowed(inv.name, settings.trivy_hosts) else []
        prev = state.get(str(inv.id))
        if not refs or not (force or needs_scan(prev, refs, now)):
            if not refs:
                state.pop(str(inv.id), None)
            elif prev:
                logger.info("Trivy %s: übersprungen, zuletzt geprüft %s (höchstens einmal in 24 h, Image-Menge unverändert)",
                            inv.name, prev.get("checked_at"))
            continue
        logger.info("Trivy %s: %d Images werden geprüft%s", inv.name, len(refs), " (manueller Scan)" if force else "")
        try:
            images = await _scan_host(await _ssh_target(db, inv), inv.name, refs)
            state[str(inv.id)] = {"refs": refs, "checked_at": now.isoformat() + "Z", "images": images}
            logger.info("Trivy %s: fertig, %d Images, %d ohne Ergebnis", inv.name, len(images),
                        sum(1 for v in images.values() if v.get("error")))
        except Exception as exc:
            logger.warning("Trivy on %s failed: %s", inv.name, exc)
            state[str(inv.id)] = {"refs": refs, "checked_at": now.isoformat() + "Z", "images": {},
                                  "error": f"Trivy fehlgeschlagen: {exc}"[:200]}
    await crud.set_setting(db, STATE_KEY, json.dumps(state), "Trivy-Ergebnisse der Docker-Images je Host")
    await db.commit()
    return state
