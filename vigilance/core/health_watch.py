"""Tells Gotify when Vigilance itself stalls: no completed scan for a long time, or an advisory source that
has failed for days. Runs hourly; the same problem is reported at most once a day."""

import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Sequence

from vigilance.database import crud
from vigilance.database.base import async_session_maker

logger = logging.getLogger(__name__)

SCAN_MAX_AGE = timedelta(hours=36)
SOURCE_MAX_AGE = timedelta(days=3)
REPEAT = timedelta(hours=24)
_last_sent: Dict[str, datetime] = {}


def find_problems(runs: Sequence, sync: Sequence, enabled, now: Optional[datetime] = None) -> Dict[str, str]:
    """{key: text} for what is wrong now. ``runs`` are scan runs (newest first), ``sync`` the source states."""
    now = now or datetime.utcnow()
    problems: Dict[str, str] = {}
    scans = [r for r in runs if r.scan_type in ("full", "incremental")]
    done = [r for r in scans if r.status == "completed" and r.completed_at]
    if scans:  # a fresh install has no run yet: nothing to report
        last = max((r.completed_at for r in done), default=None)
        if last is None or now - last > SCAN_MAX_AGE:
            err = next((r.error_message for r in scans if r.status == "failed" and r.error_message), "")
            since = f"seit {last:%d.%m.%Y %H:%M} UTC" if last else "bisher nie"
            problems["scan"] = f"Kein erfolgreicher Scan {since}." + (f" Letzter Fehler: {err[:200]}" if err else "")
    for s in sync:
        if not enabled(s.source):
            continue
        ok = s.last_success_at
        if s.last_sync_at and (ok is None or now - ok > SOURCE_MAX_AGE) and s.status == "error":
            problems[f"source:{s.source}"] = (f"Quelle {s.source} schlägt seit mehr als {SOURCE_MAX_AGE.days} Tagen fehl."
                                              + (f" {s.error_message[:200]}" if s.error_message else ""))
    return problems


def due(problems: Dict[str, str], now: Optional[datetime] = None) -> List[str]:
    """Texts not yet sent within REPEAT; forgets problems that are gone."""
    now = now or datetime.utcnow()
    for key in [k for k in _last_sent if k not in problems]:
        del _last_sent[key]
    out = []
    for key, text in problems.items():
        if key not in _last_sent or now - _last_sent[key] >= REPEAT:
            _last_sent[key] = now
            out.append(text)
    return out


async def watch_job() -> None:
    try:
        from vigilance.cve.sync import _source_enabled
        async with async_session_maker() as db:
            runs = await crud.get_recent_scan_runs(db, 20)
            sync = await crud.get_all_sync_status(db)
        texts = due(find_problems(runs, sync, _source_enabled))
        if not texts:
            return
        from vigilance.core import runtime_settings
        from vigilance.core.notifications import send_gotify_message
        g = runtime_settings.gotify_config()
        if g:
            await send_gotify_message(g, "Vigilance stockt", "\n".join(texts), priority=7)
        logger.warning("Vigilance health: %s", "; ".join(texts))
    except Exception as exc:
        logger.warning("Health watch failed: %s", exc)
