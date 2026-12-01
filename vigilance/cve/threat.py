"""Threat intelligence: is a vulnerability attacked, and how likely is an attack?

Two public sources, both without an API key:

* CISA KEV (Known Exploited Vulnerabilities): CVEs with reliable evidence of exploitation in the wild.
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
* FIRST EPSS (Exploit Prediction Scoring System): daily probability (0..1) that a CVE is exploited
  in the next 30 days, plus its percentile among all scored CVEs.
  https://epss.empiricalsecurity.com/epss_scores-current.csv.gz

Neither changes a finding's status; they only rank open findings on the threat page.
"""

import csv
import gzip
import io
import logging
import re
from datetime import date, datetime
from typing import Dict, Iterable, List, Optional, Set, Tuple

import httpx
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from vigilance.database.models import CVEEntry, EpssScore, KevEntry

logger = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
HEADERS = {"User-Agent": "Vigilance (homelab CVE monitor)"}
INTEL_SOURCES = ("kev", "epss")

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
_BATCH = 1000


def _date(value: Optional[str]) -> Optional[date]:
    try:
        return date.fromisoformat((value or "")[:10])
    except ValueError:
        return None


# ---------------------------------------------------------------- parsing (pure, tested)

def parse_kev(data: dict) -> List[dict]:
    rows = []
    for v in data.get("vulnerabilities") or []:
        cve = (v.get("cveID") or "").strip().upper()
        if not _CVE_RE.fullmatch(cve):
            continue
        rows.append({
            "cve_id": cve, "date_added": _date(v.get("dateAdded")), "due_date": _date(v.get("dueDate")),
            "ransomware": (v.get("knownRansomwareCampaignUse") or "")[:16] or None,
            "name": (v.get("vulnerabilityName") or "")[:512] or None,
            "required_action": v.get("requiredAction") or None,
            "notes": v.get("notes") or None,
        })
    return rows


def parse_epss(text: str, wanted: Optional[Set[str]] = None) -> Tuple[Optional[date], List[dict]]:
    """CSV with a comment line ('#model_version:...,score_date:2026-11-30T12:00:22Z'), header cve,epss,percentile."""
    score_date = None
    lines = text.splitlines()
    body_start = 0
    for i, line in enumerate(lines):
        if line.startswith("#"):
            m = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", line)
            if m:
                score_date = _date(m.group(1))
            continue
        body_start = i
        break
    rows = []
    for rec in csv.DictReader(io.StringIO("\n".join(lines[body_start:]))):
        cve = (rec.get("cve") or "").strip().upper()
        if wanted is not None and cve not in wanted:
            continue
        try:
            score, pct = float(rec["epss"]), float(rec["percentile"])
        except (KeyError, TypeError, ValueError):
            continue
        if not (0 <= score <= 1 and 0 <= pct <= 1):
            continue
        rows.append({"cve_id": cve, "score": score, "percentile": pct, "score_date": score_date})
    return score_date, rows


# ---------------------------------------------------------------- sync

async def known_cves(db: AsyncSession) -> Set[str]:
    """All CVE ids Vigilance has advisories for (ids and upstream aliases)."""
    out: Set[str] = set()
    for cve_id, upstream in (await db.execute(select(CVEEntry.cve_id, CVEEntry.upstream_ids))).all():
        out.update(_CVE_RE.findall(cve_id or ""))
        out.update(_CVE_RE.findall(upstream or ""))
    return out


async def _replace(db: AsyncSession, model, rows: List[dict]) -> None:
    await db.execute(delete(model))
    for i in range(0, len(rows), _BATCH):
        db.add_all(model(**r) for r in rows[i:i + _BATCH])
        await db.flush()


async def sync_kev(db: AsyncSession) -> int:
    async with httpx.AsyncClient(timeout=60, follow_redirects=True, headers=HEADERS) as client:
        response = await client.get(KEV_URL)
        response.raise_for_status()
        rows = parse_kev(response.json())
    if not rows:
        raise RuntimeError("KEV-Katalog ist leer")
    await _replace(db, KevEntry, rows)
    return len(rows)


async def sync_epss(db: AsyncSession) -> Tuple[int, Optional[date]]:
    """Download today's scores (~3 MB) and keep those of CVEs Vigilance knows."""
    async with httpx.AsyncClient(timeout=120, follow_redirects=True, headers=HEADERS) as client:
        response = await client.get(EPSS_URL)
        response.raise_for_status()
        text = gzip.decompress(response.content).decode("utf-8", "replace")
    score_date, rows = parse_epss(text, await known_cves(db))
    if score_date is None and not rows:
        raise RuntimeError("EPSS-Datei unbekannten Formats")
    await _replace(db, EpssScore, rows)
    return len(rows), score_date


async def load_intel(db: AsyncSession, cves: Iterable[str]) -> Tuple[Dict[str, KevEntry], Dict[str, EpssScore]]:
    ids = sorted(set(cves))
    kev: Dict[str, KevEntry] = {}
    epss: Dict[str, EpssScore] = {}
    for i in range(0, len(ids), _BATCH):
        chunk = ids[i:i + _BATCH]
        kev.update({k.cve_id: k for k in (await db.execute(select(KevEntry).where(KevEntry.cve_id.in_(chunk)))).scalars()})
        epss.update({e.cve_id: e for e in (await db.execute(select(EpssScore).where(EpssScore.cve_id.in_(chunk)))).scalars()})
    return kev, epss


# ---------------------------------------------------------------- workarounds from advisory text

_HEADING = re.compile(r"^\s{0,3}(#{1,6})\s*(.+?)\s*#*\s*$", re.M)
_WORKAROUND_TITLE = re.compile(r"^(workarounds?|mitigations?|mitigation and workarounds?|workarounds? and mitigations?)\b", re.I)
_NONE = re.compile(r"^\s*(there (are|is) no (known )?(workarounds?|mitigations?)|no (known )?(workarounds?|mitigations?)|none( known)?)\b", re.I)
MAX_WORKAROUND = 900


def extract_workaround(text: Optional[str]) -> Optional[str]:
    """The 'Workarounds' / 'Mitigation' section of an advisory (GitHub advisories are Markdown).

    Returns None when there is no such section or it only says there is none: Vigilance does not
    invent workarounds.
    """
    if not text:
        return None
    heads = list(_HEADING.finditer(text))
    for i, h in enumerate(heads):
        if not _WORKAROUND_TITLE.match(h.group(2)):
            continue
        level = len(h.group(1))
        end = len(text)
        for nxt in heads[i + 1:]:
            if len(nxt.group(1)) <= level:
                end = nxt.start()
                break
        body = text[h.end():end].strip()
        if not body or _NONE.match(body):
            return None
        if len(body) > MAX_WORKAROUND:
            body = body[:MAX_WORKAROUND].rsplit(" ", 1)[0] + " …"
        return body
    return None


# ---------------------------------------------------------------- threat level

EPSS_HIGH = 0.10   # >= 10 % chance of exploitation within 30 days
EPSS_MEDIUM = 0.01
LEVELS = ("acute", "high", "medium", "low")


def threat_level(*, kev: bool, epss: Optional[float], severity: str, exposure: str) -> Tuple[str, List[str]]:
    """Combine the signals into one level plus the reasons, in plain words.

    exposure: "internet" (reachable from the internet: router forward or Zoraxy route), "network" (a
    process using the package listens on a non-loopback port), "local" (loopback only), "running"
    (loaded by a running process), "idle" (installed, not loaded) or "unknown" (not determined).
    """
    loaded = exposure in ("internet", "network", "local", "running", "unknown")
    reachable = exposure in ("internet", "network")
    severe = severity in ("CRITICAL", "HIGH")
    e = epss or 0.0
    if kev and loaded:
        level = "acute"
    elif kev or (e >= EPSS_HIGH and loaded) or (reachable and severity == "CRITICAL") \
            or (exposure == "internet" and (severe or e >= EPSS_MEDIUM)):
        level = "high"
    elif (e >= EPSS_MEDIUM and loaded) or (severe and exposure in ("internet", "network", "local", "running")):
        level = "medium"
    else:
        level = "low"
    reasons = []
    if kev:
        reasons.append("wird laut CISA aktiv ausgenutzt")
    if epss is not None:
        reasons.append(f"EPSS {epss * 100:.1f} %")
    reasons.append({
        "internet": "aus dem Internet erreichbar",
        "network": "über das Netz erreichbar",
        "local": "lauscht nur lokal",
        "running": "von laufendem Prozess geladen",
        "idle": "von keinem laufenden Prozess geladen",
        "unknown": "ob geladen, unbekannt",
    }[exposure])
    return level, reasons


def debian_unimportant(level: str, kev: bool) -> str:
    """Debian rates the issue 'unimportant' (e.g. the affected code is not built). Ordinary findings drop
    to low; KEV findings only drop one step, because they are known to be attacked."""
    if kev:
        return {"acute": "high", "high": "medium"}.get(level, level)
    return "low"
