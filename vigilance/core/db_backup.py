"""Daily dump of Vigilance's own database (exceptions, reasons, scan history, settings).

PostgreSQL: ``pg_dump -Fc`` (restore with ``pg_restore``); SQLite: a copy of the file. Files go to
``/app/data/backups`` (volume ``vigilance_config``), the newest ``KEEP`` are kept. A failed run sends a Gotify
message. The dumps live on the same machine as the database: copy that folder elsewhere for a real backup.
"""

import asyncio
import logging
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional
from urllib.parse import unquote, urlparse

from vigilance.config import settings

logger = logging.getLogger(__name__)

BACKUP_DIR = Path(os.environ.get("VIGILANCE_BACKUP_DIR", "/app/data/backups"))
KEEP = 14
TIMEOUT = 300
PREFIX = "vigilance-db-"


def _dest(directory: Path, suffix: str) -> Path:
    return directory / f"{PREFIX}{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}{suffix}"


def prune(directory: Path, keep: int = KEEP) -> List[Path]:
    """Delete the oldest backups beyond ``keep``; returns the deleted files."""
    files = sorted(directory.glob(f"{PREFIX}*"), key=lambda p: p.name)
    old = files[:-keep] if keep > 0 else files
    for f in old:
        try:
            f.unlink()
        except OSError as exc:
            logger.warning("Could not delete old backup %s: %s", f, exc)
    return old


def list_backups(directory: Path = BACKUP_DIR) -> List[dict]:
    if not directory.is_dir():
        return []
    return [{"name": p.name, "size": p.stat().st_size} for p in sorted(directory.glob(f"{PREFIX}*"), reverse=True)]


async def make_backup(directory: Optional[Path] = None, url: Optional[str] = None, keep: int = KEEP) -> Path:
    """Write one backup and prune old ones. Raises RuntimeError with a short reason on failure."""
    directory = directory or BACKUP_DIR
    url = url or settings.database_url
    directory.mkdir(parents=True, exist_ok=True)
    u = urlparse(url)
    if u.scheme.startswith("sqlite"):
        src = Path(unquote(u.path))
        if not src.is_file():
            raise RuntimeError(f"SQLite-Datei nicht gefunden: {src}")
        dest = _dest(directory, ".sqlite")
        await asyncio.to_thread(shutil.copy2, src, dest)
    elif u.scheme.startswith("postgres"):
        dest = _dest(directory, ".dump")
        env = {**os.environ, "PGPASSWORD": unquote(u.password or "")}
        cmd = ["pg_dump", "-Fc", "-h", u.hostname or "localhost", "-p", str(u.port or 5432),
               "-U", unquote(u.username or ""), "-f", str(dest), u.path.lstrip("/")]
        try:
            proc = await asyncio.create_subprocess_exec(*cmd, env=env, stdout=asyncio.subprocess.PIPE,
                                                        stderr=asyncio.subprocess.PIPE)
            _, err = await asyncio.wait_for(proc.communicate(), TIMEOUT)
        except FileNotFoundError:
            raise RuntimeError("pg_dump ist nicht installiert")
        except asyncio.TimeoutError:
            proc.kill()
            dest.unlink(missing_ok=True)
            raise RuntimeError(f"pg_dump nach {TIMEOUT} s abgebrochen")
        if proc.returncode != 0:
            dest.unlink(missing_ok=True)
            raise RuntimeError(f"pg_dump fehlgeschlagen: {err.decode(errors='replace').strip()[:300]}")
    else:
        raise RuntimeError(f"Datenbank-Typ nicht unterstützt: {u.scheme}")
    if dest.suffix == ".dump":
        await _verify_dump(dest)
    if dest.stat().st_size == 0:
        dest.unlink(missing_ok=True)
        raise RuntimeError("Die Sicherung ist leer")
    prune(directory, keep)
    logger.info("Database backup written: %s (%d bytes)", dest, dest.stat().st_size)
    return dest


async def _verify_dump(dest: Path) -> None:
    """``pg_restore --list`` reads the whole table of contents; a damaged or cut-off dump fails here."""
    try:
        proc = await asyncio.create_subprocess_exec("pg_restore", "--list", str(dest), stdout=asyncio.subprocess.PIPE,
                                                    stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(proc.communicate(), 60)
    except FileNotFoundError:
        raise RuntimeError("pg_restore ist nicht installiert")
    except asyncio.TimeoutError:
        proc.kill()
        dest.unlink(missing_ok=True)
        raise RuntimeError("pg_restore --list brauchte über 60 s")
    if proc.returncode != 0 or b"TABLE" not in out:
        dest.unlink(missing_ok=True)
        raise RuntimeError(f"Der Dump ist nicht lesbar: {err.decode(errors='replace').strip()[:200] or 'keine Tabellen'}")


async def backup_job() -> None:
    """Scheduled: back up, tell Gotify if it fails."""
    try:
        await make_backup()
    except Exception as exc:
        logger.error("Database backup failed: %s", exc)
        try:
            from vigilance.core import runtime_settings
            from vigilance.core.notifications import send_gotify_message
            g = runtime_settings.gotify_config()
            if g:
                await send_gotify_message(g, "Vigilance: Datensicherung fehlgeschlagen", str(exc), priority=7)
        except Exception as exc2:
            logger.warning("Could not send the backup failure notice: %s", exc2)
