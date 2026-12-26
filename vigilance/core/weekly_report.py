"""Weekly summary to Gotify: how many findings are open, what is new and what was fixed this week, which
hosts still need a restart. Monday 07:00 UTC. Sent only if Gotify is switched on."""

import json
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional

from sqlalchemy import func, select

from vigilance.database.base import async_session_maker
from vigilance.database.models import CVEEntry, Inventory, VulnerabilityFinding as F

logger = logging.getLogger(__name__)

ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def format_report(open_by_sev: Dict[str, int], fixable: int, new: int, fixed: int, restart_hosts: List[str],
                  now: Optional[datetime] = None) -> str:
    now = now or datetime.utcnow()
    total = sum(open_by_sev.values())
    sev = ", ".join(f"{open_by_sev[s]} {s.lower()}" for s in ORDER if open_by_sev.get(s)) or "keine"
    lines = [f"Stand {now:%d.%m.%Y}",
             f"Offen: {total} Befunde ({sev}), davon {fixable} mit Fix.",
             f"Diese Woche: {new} neu, {fixed} behoben."]
    if restart_hosts:
        shown = ", ".join(restart_hosts[:10]) + (" …" if len(restart_hosts) > 10 else "")
        lines.append(f"Neustart nötig: {shown}.")
    else:
        lines.append("Kein Host wartet auf einen Neustart.")
    return "\n".join(lines)


async def collect(db, now: Optional[datetime] = None) -> str:
    now = now or datetime.utcnow()
    since = now - timedelta(days=7)
    rows = (await db.execute(select(CVEEntry.severity, func.count()).select_from(F).join(CVEEntry, CVEEntry.id == F.cve_entry_id)
                             .where(F.status == "open").group_by(CVEEntry.severity))).all()
    open_by_sev: Dict[str, int] = {}
    for sev, n in rows:
        open_by_sev[sev or "NONE"] = n
    fixable = (await db.execute(select(func.count()).select_from(F).where(F.status == "open", F.fix_available.is_(True)))).scalar() or 0
    new = (await db.execute(select(func.count()).select_from(F).where(F.first_seen_at >= since))).scalar() or 0
    fixed = (await db.execute(select(func.count()).select_from(F).where(F.status == "fixed", F.resolved_at >= since))).scalar() or 0
    from vigilance.discovery.exposure import restart_needed
    hosts: List[str] = []
    for inv in (await db.execute(select(Inventory))).scalars().all():
        try:
            ex = (json.loads(inv.removal_check or "{}") or {}).get("exposure") or {}
        except ValueError:
            continue
        r = restart_needed(ex, inv.type)
        if r and r["reboot"]:
            hosts.append(inv.name)
    return format_report(open_by_sev, fixable, new, fixed, sorted(hosts), now)


async def report_job() -> None:
    try:
        from vigilance.core import runtime_settings
        from vigilance.core.notifications import send_gotify_message
        g = runtime_settings.gotify_config()
        if not g:
            return
        async with async_session_maker() as db:
            text = await collect(db)
        ok, err = await send_gotify_message(g, "Vigilance: Wochenbericht", text, priority=3)
        if not ok:
            logger.info("Weekly report not sent: %s", err)
    except Exception as exc:
        logger.warning("Weekly report failed: %s", exc)
