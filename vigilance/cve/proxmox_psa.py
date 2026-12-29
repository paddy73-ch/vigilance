"""Proxmox security advisories (PSA) from the community feed https://proxmoxcve.com/de/feed.xml.

Debian has no data for ``pve-*``, ``proxmox-*`` and ``pmg-*`` packages and NVD lists only a part of the
Proxmox advisories (``discovery/pve_cves.py`` covers ``pve-manager`` only). This feed names, per advisory,
the affected packages and the first fixed version. Item format (RSS 2.0)::

    <title>[PVE] PSA-2026-00148-1: QEMU guest to host escape via vhost-net</title>
    <description>CVSS: 8.2 Hoch
    Pakete: pve-qemu-kvm
    Behoben: - pve-qemu-kvm >= 11.1.3-5</description>

Limits, shown to the user as a hint on every finding from this source:

* The feed is a third-party site, not Proxmox itself, and carries no CVE IDs (the PSA number is the ID).
* Only the fixed version is known, not where the problem started. Fixed versions are those of the current
  release series; ``introduced`` is therefore the major version of the fix (``9~`` for ``9.2.25``), so a
  host on an older series (``qemu-server 8.x``) is not reported against the fix of the newer one.
* Kernel advisories name kernel images (``proxmox-kernel-7.0.14-30-pve``), not the packages hosts report;
  they are stored for reference without a finding.
"""

import logging
import re
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime
from typing import List, Optional, Tuple

import httpx

from vigilance.cve.cvss import score_to_severity
from vigilance.cve.models import AffectedRange, CVEData, Reference

logger = logging.getLogger(__name__)

FEED_URL = "https://proxmoxcve.com/de/feed.xml"
SOURCE = "proxmox"

_TITLE = re.compile(r"^\[([^\]]+)\]\s*(PSA-\d{4}-\d+-\d+)\s*:\s*(.+)$")
_CVSS = re.compile(r"CVSS:\s*(\d+(?:\.\d+)?)")
# "- pve-qemu-kvm >= 11.1.3-5", "- pmg-gui (>= 5.2.4)", "pmg-api >= 9.1.6" (the first item has no dash)
_FIX = re.compile(r"(?:^|\s)-?\s*([a-z0-9][a-z0-9+.\-()]*?)\s+\(?>=\s*([0-9][^\s)]*)\)?")


def parse_fixes(text: str) -> List[Tuple[str, str]]:
    """[(package, first fixed version)] from the text after ``Behoben:``."""
    fixes = []
    for m in _FIX.finditer(" " + text):
        pair = (m.group(1), m.group(2))
        if pair not in fixes:
            fixes.append(pair)
    return fixes


def introduced_for(fixed: str) -> str:
    """Lowest version that can belong to the fix's release series: the major number, sorted before ``N.x``."""
    m = re.match(r"(?:\d+:)?(\d+)", fixed)
    return f"{m.group(1)}~" if m else "0"


def parse_feed(xml_text: str) -> List[CVEData]:
    root = ET.fromstring(xml_text)
    result = []
    for item in root.findall("./channel/item"):
        m = _TITLE.match((item.findtext("title") or "").strip())
        if not m:
            continue
        products, psa_id, title = m.group(1), m.group(2), m.group(3).strip()
        body = item.findtext("description") or ""
        fixed_text = body.split("Behoben:", 1)[1] if "Behoben:" in body else ""
        packages = re.search(r"Pakete:\s*(.+)", body)
        fixes = parse_fixes(fixed_text)
        score_m = _CVSS.search(body)
        score = float(score_m.group(1)) if score_m else None
        published = None
        try:
            published = parsedate_to_datetime(item.findtext("pubDate") or "").replace(tzinfo=None)
        except (TypeError, ValueError):
            pass
        link = (item.findtext("link") or "").strip()
        ranges = [AffectedRange(type="DEBIAN", introduced=introduced_for(v), fixed=v, repo=p, ecosystem="Debian:Proxmox")
                  for p, v in fixes]
        result.append(CVEData(
            cve_id=psa_id,
            source=SOURCE,
            title=title[:250],
            description=f"[{products}] {title}\nPakete: {packages.group(1).strip() if packages else '-'}\n"
                        f"Behoben: {fixed_text.strip() or '-'}",
            severity=score_to_severity(score) if score is not None else None,
            cvss_score=score,
            affected_ranges=ranges,
            references=[Reference(url=link, type="ADVISORY")] if link.startswith("https://") else [],
            published_at=published,
            modified_at=published,
            raw_data={"products": products, "link": link, "fixes": fixes, "unparsed": not fixes},
        ))
    return result


def summary(advisories: List[CVEData]) -> str:
    unparsed = [a.cve_id for a in advisories if a.raw_data.get("unparsed")]
    text = f"{len(advisories)} Advisories, {len(advisories) - len(unparsed)} mit Fix-Version für ein Paket"
    if unparsed:
        text += f", {len(unparsed)} ohne Paketversion (zum Beispiel Kernel): {', '.join(unparsed)}"
    return text + "."


def limitation_note() -> str:
    return ("Aus dem Feed proxmoxcve.com (keine offizielle Proxmox-Quelle, ohne CVE-Nummer). Bekannt ist nur die "
            "Version mit dem Fix; Hosts mit einer älteren Hauptversion des Pakets werden nicht gemeldet.")


async def fetch_advisories() -> List[CVEData]:
    async with httpx.AsyncClient(timeout=30, follow_redirects=True,
                                 headers={"User-Agent": "Vigilance (homelab CVE monitor)"}) as client:
        response = await client.get(FEED_URL)
        response.raise_for_status()
    advisories = parse_feed(response.text)
    logger.info("Proxmox PSA: %s", summary(advisories))
    return advisories


PREFIXES = ("pve-", "libpve-", "proxmox-", "libproxmox-", "librust-proxmox-", "librust-perlmod", "libpmg-", "pmg-",
            "qemu-server", "lxc-pve", "novnc-pve", "spiceterm", "vncterm", "rrdcached")


def is_proxmox_tool(tool) -> bool:
    """A package the feed can be about (decides whether the feed is fetched at all)."""
    return any(((name or "").lower().startswith(PREFIXES)) for name in (tool.source_name, tool.tool_name))
