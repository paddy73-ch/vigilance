"""Known vulnerabilities of Proxmox VE itself (NVD, by CPE ``cpe:2.3:a:proxmox:virtual_environment``).

The package scan cannot judge ``pve-*`` and ``proxmox-*`` packages (no Debian data for them). The version of
``pve-manager`` is the Proxmox VE version, so NVD's version ranges for the product apply directly. Not covered:
the Proxmox kernel (it follows Ubuntu's kernel with its own backports; upstream version ranges would be wrong in
both directions) and Proxmox Backup Server / Mail Gateway. NVD does not list every Proxmox advisory, so
"nothing found" is not "nothing there". The result is stored in ``pve.state`` and shown on the host page of the node.
"""

import json
import logging
import re
from datetime import datetime
from typing import List, Optional, Tuple

logger = logging.getLogger(__name__)

STATE_KEY = "pve.state"
CPE = "cpe:2.3:a:proxmox:virtual_environment"
PACKAGE = "pve-manager"


def _vt(v: str) -> Tuple[int, ...]:
    m = re.match(r"\d+(?:\.\d+)*", v or "")
    return tuple(int(x) for x in m.group(0).split(".")) if m else ()


def applies(version: str, match: dict) -> Optional[bool]:
    """Does an NVD cpeMatch of virtual_environment apply to this version? None if it cannot be told."""
    if not match.get("vulnerable"):
        return False
    parts = match.get("criteria", "").split(":")
    exact = parts[5] if len(parts) > 5 else "*"
    v = _vt(version)
    if not v:
        return None
    if exact not in ("*", "-"):
        return _vt(exact) == v
    lo_in, lo_ex = match.get("versionStartIncluding"), match.get("versionStartExcluding")
    hi_ex, hi_in = match.get("versionEndExcluding"), match.get("versionEndIncluding")
    if not any((lo_in, lo_ex, hi_ex, hi_in)):
        return None
    if lo_in and v < _vt(lo_in):
        return False
    if lo_ex and v <= _vt(lo_ex):
        return False
    if hi_ex and v >= _vt(hi_ex):
        return False
    if hi_in and v > _vt(hi_in):
        return False
    return True


def parse_cves(data: dict, version: str) -> List[dict]:
    out = []
    for item in data.get("vulnerabilities") or []:
        c = item.get("cve") or {}
        verdicts = []
        for conf in c.get("configurations") or []:
            for node in conf.get("nodes") or []:
                for m in node.get("cpeMatch") or []:
                    if "virtual_environment" in m.get("criteria", ""):
                        verdicts.append(applies(version, m))
        if True in verdicts:
            state = "affected"
        elif None in verdicts:
            state = "unclear"
        else:
            continue
        metrics = c.get("metrics") or {}
        score, sev = None, None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
            if metrics.get(key):
                d = metrics[key][0].get("cvssData") or {}
                score, sev = d.get("baseScore"), d.get("baseSeverity") or metrics[key][0].get("baseSeverity")
                break
        desc = next((d["value"] for d in c.get("descriptions") or [] if d.get("lang") == "en"), "")
        out.append({"id": c.get("id"), "state": state, "score": score, "severity": sev, "summary": desc[:300]})
    out.sort(key=lambda x: (x["state"] != "affected", -(x["score"] or 0), x["id"] or ""))
    return out


async def refresh(db) -> dict:
    """Read pve-manager's version from the last scan of the node, look up NVD, store the result."""
    from sqlalchemy import select
    from vigilance.cve.sync import _source_enabled
    from vigilance.database import crud
    from vigilance.database.models import DiscoveredTool, Inventory, KevEntry
    row = (await db.execute(
        select(DiscoveredTool.detected_version).join(Inventory, Inventory.id == DiscoveredTool.inventory_id)
        .where(Inventory.type == "node", DiscoveredTool.tool_name == PACKAGE).limit(1))).first()
    if not row or not row[0]:
        return {"configured": False}
    version = row[0]
    state: dict = {"version": version, "checked_at": datetime.utcnow().isoformat() + "Z"}
    if not _source_enabled("nvd"):
        state["error"] = "NVD-Quelle ist ausgeschaltet (Verwaltung → Quellen); Lücken von Proxmox VE nicht geprüft."
    else:
        try:
            from vigilance.discovery.router import nvd_fetch
            cves = parse_cves(await nvd_fetch(CPE), version)
            ids = [c["id"] for c in cves]
            kev = {k.cve_id for k in (await db.execute(select(KevEntry).where(KevEntry.cve_id.in_(ids or [""])))).scalars()}
            for c in cves:
                c["kev"] = c["id"] in kev
            state["cves"] = cves
        except Exception as exc:
            state["error"] = f"NVD nicht erreichbar: {exc}"[:200]
    await crud.set_setting(db, STATE_KEY, json.dumps(state), "Letzte Prüfung von Proxmox VE auf bekannte Lücken")
    await db.commit()
    return state
