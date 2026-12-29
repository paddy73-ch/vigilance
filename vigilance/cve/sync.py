"""CVE sync: fetch advisories only for the discovered tools, then match.

Flow per run (see core.scheduler.run_pipeline):
    scan (tools) -> sync (only for those tools) -> match -> lifecycle/notifications
"""

import asyncio
import json
import logging
from datetime import datetime, timedelta
from typing import Awaitable, Callable, Dict, List, Optional, Sequence, Set

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from vigilance.config import settings
from vigilance.cve import ghsa as ghsa_mod
from vigilance.cve import osv as osv_mod
from vigilance.cve import proxmox_psa as proxmox_mod
from vigilance.cve import tailscale as tailscale_mod
from vigilance.cve.debian import sync_debian
from vigilance.cve.findings import DirectMatches, MatchStats, match_findings
from vigilance.cve.matcher import _extract_package_from_cpe
from vigilance.cve.models import CVEData
from vigilance.core import progress
from vigilance.cve.nvd import MAX_MODIFIED_WINDOW, IncrementalRejected, sync_nvd
from vigilance.cve.ubuntu import sync_ubuntu
from vigilance.database import crud
from vigilance.database.models import CVEEntry, DiscoveredTool

logger = logging.getLogger(__name__)

ALL_SOURCES = ("osv", "ghsa", "tailscale", "proxmox", "nvd", "debian", "ubuntu")
# Threat intelligence: no advisories of their own, only rank open findings (cve/threat.py)
from vigilance.cve.threat import INTEL_SOURCES  # noqa: E402
LISTED_SOURCES = ALL_SOURCES + INTEL_SOURCES
EPSS_MIN_AGE = timedelta(hours=12)  # EPSS is published once a day
# NVD: between full passes only the CVEs changed since the last run are fetched. A full pass also runs
# when a package name appears that the last full pass did not filter for (its older CVEs are needed).
NVD_FULL_PASS_EVERY = timedelta(days=7)
NVD_FULL_AT = "nvd.full_pass_at"
NVD_FULL_NAMES = "nvd.full_pass_names"
NVD_SYNCED_FROM = "nvd.synced_from"
NVD_BUDGET_INCREMENTAL = 300.0   # seconds; a changes-only pass is a page or two
NVD_BUDGET_FULL = 1500.0         # a full pass, rate-limit waits included
NVD_RETRY_AFTER_ERROR = timedelta(hours=1)
MAX_INDIVIDUAL_NOTIFICATIONS = 20


def _source_enabled(source: str) -> bool:
    from vigilance.core.runtime_settings import SOURCE_OVERRIDES
    if source in SOURCE_OVERRIDES:  # switched in the UI
        return SOURCE_OVERRIDES[source]
    if source in INTEL_SOURCES:
        cfg = getattr(settings.cve_sync, source, None) if settings.cve_sync else None
        return bool((cfg or {}).get("enabled", True))
    if source in ("tailscale", "proxmox", "nvd"):
        # tailscale: vendor source, only queried when the package is installed.
        # proxmox: advisory feed, only queried when a Proxmox package (pve-*, proxmox-*, pmg-* ...) is installed.
        # nvd: also needed for the router firmware. Both on unless switched off.
        cfg = getattr(settings.cve_sync, source, None) if settings.cve_sync else None
        return bool((cfg or {}).get("enabled", True))
    if not settings.cve_sync:
        return source in ("osv", "ghsa")
    cfg = getattr(settings.cve_sync, source, {}) or {}
    return bool(cfg.get("enabled", False))


def tool_lookup_names(tools: Sequence[DiscoveredTool]) -> Set[str]:
    """Exact (lower-case) names used to filter range-based sources: source package + binary name."""
    names = set()
    for tool in tools:
        if tool.source_name:
            names.add(tool.source_name.lower())
        if tool.tool_name:
            names.add(tool.tool_name.lower())
    return names


def cve_affects_names(cve_data: CVEData, names: Set[str]) -> bool:
    """True if one of the advisory's packages is exactly one of the given names."""
    for r in cve_data.affected_ranges or []:
        repo = (r.repo or "").lower()
        if not repo:
            continue
        if repo.startswith("cpe:"):
            repo = _extract_package_from_cpe(repo)
        if repo in names:
            return True
    return False


def annotate_enabled(statuses):
    """Set ``enabled`` on CVESyncStatus rows (not stored; follows config)."""
    for status in statuses:
        status.enabled = _source_enabled(status.source)
    return statuses


class CVESyncOrchestrator:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.last_match: Optional[MatchStats] = None
        self._rolled_back = False

    async def _load_tools(self) -> List[DiscoveredTool]:
        result = await self.db.execute(
            select(DiscoveredTool)
            .where(DiscoveredTool.removed_at.is_(None))  # packages no longer installed are not matched
            .options(selectinload(DiscoveredTool.inventory))
        )
        return list(result.scalars().all())

    async def sync_all(self, sources: Optional[Sequence[str]] = None, scan_run_id: Optional[int] = None) -> Dict[str, dict]:
        """Sync the given (default: all enabled) sources for the discovered tools, then match."""
        from vigilance.core.runtime_settings import load_source_overrides
        await load_source_overrides(self.db)  # the CLI runs in its own process
        wanted = [s for s in (sources or ALL_SOURCES) if s in ALL_SOURCES and (sources or _source_enabled(s))]
        intel = [s for s in (sources or INTEL_SOURCES) if s in INTEL_SOURCES and (sources or _source_enabled(s))]
        tools = await self._load_tools()
        results: Dict[str, dict] = {}
        direct: Dict[str, DirectMatches] = {}

        if not tools:
            logger.info("No discovered tools yet - skipping CVE sync")
            return {s: {"status": "skipped", "count": 0, "message": "No discovered tools"} for s in wanted + intel}

        names = tool_lookup_names(tools)

        # The downloads run at the same time (network only, no database); each result is then stored
        # one after the other in the usual order, because the database session is not shared.
        fetches: Dict[str, asyncio.Task] = {}

        def start(source: str, coro_fn: Callable[[], Awaitable]):
            async def timed():
                async with progress.step(source):
                    return await coro_fn()
            fetches[source] = asyncio.create_task(timed(), name=f"sync-{source}")

        if "osv" in wanted:
            known = await self._known_osv_records()

            async def run_osv():
                outcome = await osv_mod.sync_osv_for_tools(tools, known)
                direct["osv"] = DirectMatches(osv_mod.tool_query_key, outcome.matches)
                return outcome.cves
            start("osv", run_osv)

        ghsa_needed = "ghsa" in wanted and any(ghsa_mod.tool_query_key(t) for t in tools)
        if ghsa_needed:
            async def run_ghsa():
                outcome = await ghsa_mod.sync_ghsa_for_tools(tools)
                direct["ghsa"] = DirectMatches(ghsa_mod.tool_query_key, outcome.matches)
                return outcome.cves
            start("ghsa", run_ghsa)

        tailscale_needed = "tailscale" in wanted and any(
            (t.source_name or t.tool_name) == tailscale_mod.PACKAGE for t in tools)
        bulletins: list = []
        if tailscale_needed:
            async def run_tailscale():
                bulletins.extend(await tailscale_mod.fetch_bulletins())
                return bulletins
            start("tailscale", run_tailscale)

        proxmox_needed = "proxmox" in wanted and any(proxmox_mod.is_proxmox_tool(t) for t in tools)
        advisories: list = []
        if proxmox_needed:
            async def run_proxmox():
                advisories.extend(await proxmox_mod.fetch_advisories())
                return advisories
            start("proxmox", run_proxmox)

        if "debian" in wanted:
            suites = (settings.cve_sync.debian if settings.cve_sync else {}).get("suites", ["bookworm", "trixie"])
            start("debian", lambda: sync_debian(suites))

        if "ubuntu" in wanted:
            releases = (settings.cve_sync.ubuntu if settings.cve_sync else {}).get("releases", ["noble", "jammy"])
            start("ubuntu", lambda: sync_ubuntu(releases))

        nvd_plan = None
        nvd_skip = await self._nvd_skip(forced=bool(sources)) if "nvd" in wanted else None
        if "nvd" in wanted and not nvd_skip:
            nvd_plan = await self._nvd_plan(names)
            cfg = settings.cve_sync.nvd if settings.cve_sync else {}
            keep = (lambda c: cve_affects_names(c, names)) if names is not None else None

            async def run_nvd():
                since = nvd_plan["since"]
                if since is not None:
                    try:
                        progress.begin("nvd", "nur Änderungen seit " + since.strftime("%d.%m. %H:%M"))
                        return await sync_nvd(30, keep=keep, modified_since=since, budget=NVD_BUDGET_INCREMENTAL)
                    except IncrementalRejected as exc:
                        logger.info("NVD: %s; doing a full pass", exc)
                        nvd_plan["since"] = None
                progress.begin("nvd", "vollständiger Durchlauf")
                return await sync_nvd(30, max_pages=cfg.get("max_pages", 0), keep=keep, budget=NVD_BUDGET_FULL)
            start("nvd", run_nvd)

        def fetched(source: str):
            return lambda: fetches[source]

        try:
            if "osv" in fetches:
                results["osv"] = await self._sync_source("osv", fetched("osv"))

            if "ghsa" in wanted:
                if ghsa_needed:
                    results["ghsa"] = await self._sync_source("ghsa", fetched("ghsa"))
                else:
                    results["ghsa"] = {"status": "skipped", "count": 0,
                                       "message": "Keine Pakete aus pip, npm, Go usw. installiert. Für Debian-Pakete nicht nötig."}
                    await self._set_status("ghsa", status="skipped", entries_count=0,
                                           last_sync_at=datetime.utcnow(),
                                           error_message=results["ghsa"]["message"])

            if "tailscale" in wanted:
                if tailscale_needed:
                    results["tailscale"] = await self._sync_source("tailscale", fetched("tailscale"))
                    if results["tailscale"].get("status") == "success":
                        # Shown on the sources page: how the bulletins were classified
                        await self._set_status("tailscale", error_message=tailscale_mod.summary(bulletins))
                else:
                    results["tailscale"] = {"status": "skipped", "count": 0,
                                            "message": "Tailscale ist auf keinem Host installiert."}
                    await self._set_status("tailscale", status="skipped", entries_count=0,
                                           last_sync_at=datetime.utcnow(), error_message=results["tailscale"]["message"])

            if "proxmox" in wanted:
                if proxmox_needed:
                    results["proxmox"] = await self._sync_source("proxmox", fetched("proxmox"))
                    if results["proxmox"].get("status") == "success":
                        await self._set_status("proxmox", error_message=proxmox_mod.summary(advisories))
                else:
                    results["proxmox"] = {"status": "skipped", "count": 0,
                                          "message": "Auf keinem Host ist ein Proxmox-Paket installiert."}
                    await self._set_status("proxmox", status="skipped", entries_count=0,
                                           last_sync_at=datetime.utcnow(), error_message=results["proxmox"]["message"])

            if "debian" in fetches:
                results["debian"] = await self._sync_source("debian", fetched("debian"), names)

            if "ubuntu" in fetches:
                results["ubuntu"] = await self._sync_source("ubuntu", fetched("ubuntu"), names)

            for source in intel:
                async with progress.step(source):
                    results[source] = await self._sync_intel(source, forced=bool(sources))

            # last: NVD is the slowest source (a full pass is ~170 pages at one request per second with a
            # key, per 6 s without); changes only since the last run are usually one page
            if nvd_skip:
                results["nvd"] = nvd_skip
            if "nvd" in fetches:
                results["nvd"] = await self._sync_source("nvd", fetched("nvd"), names)
                if results["nvd"].get("status") == "success":
                    await self._nvd_done(nvd_plan, names)
        finally:
            for task in fetches.values():  # an error above must not leave downloads running
                if not task.done():
                    task.cancel()

        if self._rolled_back:
            # A rollback expires all loaded objects; reload before matching (no lazy loads in async).
            tools = await self._load_tools()
        active = {s for s, r in results.items() if r.get("status") == "success"}
        off = {s for s in ALL_SOURCES if not _source_enabled(s)}
        async with progress.step("match"):
            self.last_match = await match_findings(self.db, tools, direct, active, scan_run_id=scan_run_id,
                                                   disabled_sources=off)
        from vigilance.core.snapshots import write_daily_snapshot
        await write_daily_snapshot(self.db)
        await self.db.commit()
        await self._notify(self.last_match)
        return results

    async def _nvd_skip(self, forced: bool) -> Optional[dict]:
        """NVD changes slowly and is the slowest source: after a successful run it is asked again only after
        ``interval_hours`` (default 24, config cve_sync.nvd), after an error only after an hour. The button
        "CVE-Daten abgleichen" for NVD (``forced``) always runs. A skipped run counts as successful, so the
        stored NVD advisories stay in use."""
        if forced:
            return None
        status = await crud.get_sync_status(self.db, "nvd")
        if not status:
            return None
        now = datetime.utcnow()
        cfg = (settings.cve_sync.nvd if settings.cve_sync else {}) or {}
        every = timedelta(hours=float(cfg.get("interval_hours") or 24))
        if status.status == "success" and status.last_success_at and now - status.last_success_at < every:
            nxt = status.last_success_at + every
            logger.info("NVD: skipped, last successful run %s (next after %s UTC)", status.last_success_at, nxt)
            return {"status": "success", "count": 0, "skipped": True,
                    "message": f"NVD übersprungen: zuletzt abgeglichen, nächster Abgleich ab {nxt:%d.%m. %H:%M} UTC"}
        if status.status == "error" and status.last_sync_at and now - status.last_sync_at < NVD_RETRY_AFTER_ERROR:
            logger.info("NVD: skipped, failed at %s; trying again after an hour", status.last_sync_at)
            return {"status": "error", "count": 0, "skipped": True,
                    "error": "NVD: letzter Abgleich schlug fehl, nächster Versuch nach einer Stunde"}
        return None

    async def _nvd_plan(self, names: Optional[Set[str]]) -> dict:
        """{"since": datetime or None (full pass), "started": now}."""
        now = datetime.utcnow()
        plan = {"since": None, "started": now}
        if settings.cve_sync and (settings.cve_sync.nvd or {}).get("max_pages"):
            return plan  # a capped pass reads the newest pages; keep that behaviour
        try:
            full_at = datetime.fromisoformat(await crud.get_setting(self.db, NVD_FULL_AT) or "")
            synced_from = datetime.fromisoformat(await crud.get_setting(self.db, NVD_SYNCED_FROM) or "")
            covered = set(json.loads(await crud.get_setting(self.db, NVD_FULL_NAMES) or "null") or [])
        except (TypeError, ValueError):
            return plan
        if now - full_at > NVD_FULL_PASS_EVERY or now - synced_from > MAX_MODIFIED_WINDOW:
            return plan
        if names is not None and not names <= covered:
            logger.info("NVD: %d new package names since the last full pass; doing a full pass", len(names - covered))
            return plan
        plan["since"] = synced_from
        return plan

    async def _nvd_done(self, plan: Optional[dict], names: Optional[Set[str]]) -> None:
        """Remember where the next NVD run can start."""
        if not plan:
            return
        await crud.set_setting(self.db, NVD_SYNCED_FROM, plan["started"].isoformat(),
                               "NVD: Start des letzten erfolgreichen Abgleichs")
        if plan["since"] is None:  # this was a full pass
            await crud.set_setting(self.db, NVD_FULL_AT, plan["started"].isoformat(),
                                   "NVD: letzter vollständiger Durchlauf")
            await crud.set_setting(self.db, NVD_FULL_NAMES, json.dumps(sorted(names or [])),
                                   "NVD: Paketnamen, nach denen der letzte vollständige Durchlauf gefiltert hat")
        await self.db.commit()

    async def _sync_intel(self, source: str, forced: bool) -> dict:
        """KEV / EPSS: replace the stored table; the advisories themselves are untouched."""
        from vigilance.cve import threat
        start = datetime.utcnow()
        if source == "epss" and not forced:
            status = await crud.get_sync_status(self.db, "epss")
            if status and status.status == "success" and status.last_success_at \
                    and start - status.last_success_at < EPSS_MIN_AGE:
                return {"status": "skipped", "count": status.entries_count, "message": "Heute schon geladen"}
        try:
            await self._set_status(source, status="running", error_message=None)
            if source == "kev":
                count, note = await threat.sync_kev(self.db), None
            else:
                count, day = await threat.sync_epss(self.db)
                note = f"Werte vom {day:%d.%m.%Y}" if day else None
            await self.db.commit()
            await self._set_status(source, last_sync_at=datetime.utcnow(), last_success_at=datetime.utcnow(),
                                   entries_count=count, status="success", error_message=note,
                                   next_sync_at=datetime.utcnow() + timedelta(hours=settings.cve_sync_interval_hours or 6))
            return {"status": "success", "count": count, "duration": (datetime.utcnow() - start).total_seconds()}
        except Exception as e:
            await self.db.rollback()
            self._rolled_back = True
            msg = str(e) or e.__class__.__name__
            logger.error("Sync failed for %s: %s", source, msg)
            await self._set_status(source, last_sync_at=datetime.utcnow(), status="error", error_message=msg)
            return {"status": "error", "error": msg, "duration": (datetime.utcnow() - start).total_seconds()}

    async def _known_osv_records(self) -> Dict[str, Optional[datetime]]:
        """OSV ids already stored with the current parser (so unchanged ones are not re-downloaded)."""
        rows = await self.db.execute(
            select(CVEEntry.cve_id, CVEEntry.modified_at).where(
                CVEEntry.source == "osv",
                CVEEntry.raw_data.contains(osv_mod.PARSER_MARKER),
            )
        )
        return {cve_id: modified for cve_id, modified in rows.all()}

    async def _set_status(self, source: str, **kwargs):
        await crud.update_sync_status(self.db, source, **kwargs)
        await self.db.commit()

    async def _store(self, cve_data_list: List[CVEData]) -> int:
        for cve_data in cve_data_list:
            await crud.upsert_cve_entry(
                self.db,
                cve_id=cve_data.cve_id,
                source=cve_data.source,
                title=cve_data.title,
                description=cve_data.description,
                severity=cve_data.severity,
                cvss_score=cve_data.cvss_score,
                cvss_vector=cve_data.cvss_vector,
                affected_ranges=json.dumps([r.__dict__ for r in cve_data.affected_ranges]),
                references=json.dumps([r.__dict__ for r in cve_data.references]),
                published_at=cve_data.published_at,
                modified_at=cve_data.modified_at,
                raw_data=json.dumps(cve_data.raw_data),
                upstream_ids=",".join(cve_data.aliases)[:512] or None,
                fetched_at=datetime.utcnow(),
            )
        await self.db.flush()
        return len(cve_data_list)

    async def _sync_source(
        self,
        source: str,
        sync_func: Callable[[], Awaitable[List[CVEData]]],
        names: Optional[Set[str]] = None,
    ) -> dict:
        """Run one source. ``names`` filters range-based sources to exact package names."""
        start_time = datetime.utcnow()
        try:
            await self._set_status(source, status="running", error_message=None)
            logger.info("Starting CVE sync for %s", source)
            cve_data_list = await sync_func()

            if names is not None:
                before = len(cve_data_list)
                cve_data_list = [c for c in cve_data_list if cve_affects_names(c, names)]
                logger.info("%s: kept %d of %d advisories matching discovered packages",
                            source, len(cve_data_list), before)

            count = await self._store(cve_data_list)
            await self.db.commit()
            total = await crud.count_cve_entries(self.db, source)
            interval = settings.cve_sync_interval_hours or 6
            await self._set_status(
                source,
                last_sync_at=datetime.utcnow(),
                last_success_at=datetime.utcnow(),
                entries_count=total,
                status="success",
                error_message=None,
                next_sync_at=datetime.utcnow() + timedelta(hours=interval),
            )
            logger.info("Completed CVE sync for %s: %d stored/updated, %d total", source, count, total)
            return {"status": "success", "count": count, "total": total,
                    "duration": (datetime.utcnow() - start_time).total_seconds()}
        except Exception as e:
            from tenacity import RetryError
            if isinstance(e, RetryError) and e.last_attempt.failed and e.last_attempt.exception() is not None:
                e = e.last_attempt.exception()
            await self.db.rollback()
            self._rolled_back = True
            error_msg = str(e) or e.__class__.__name__
            logger.error("CVE sync failed for %s: %s", source, error_msg)
            await self._set_status(source, last_sync_at=datetime.utcnow(), status="error", error_message=error_msg)
            return {"status": "error", "error": error_msg,
                    "duration": (datetime.utcnow() - start_time).total_seconds()}

    async def _load_for_notification(self, ids):
        from sqlalchemy import select
        from sqlalchemy.orm import selectinload
        from vigilance.database.models import DiscoveredTool, Inventory, VulnerabilityFinding
        rows = await self.db.execute(
            select(VulnerabilityFinding).where(VulnerabilityFinding.id.in_(ids)).options(
                selectinload(VulnerabilityFinding.cve),
                selectinload(VulnerabilityFinding.tool).selectinload(DiscoveredTool.inventory)
                .selectinload(Inventory.node),
            ).execution_options(populate_existing=True))
        return list(rows.scalars().all())

    async def _notify(self, stats: MatchStats):
        """Notify new findings; many at once (e.g. first run) are sent as one summary."""
        if not stats or not stats.new_findings:
            return
        from vigilance.core import notifications as notif
        from vigilance.core.runtime_settings import gotify_ready
        if not gotify_ready():  # switched off or incomplete: nothing to send, nothing to log per finding
            return
        config = settings.notifications.gotify
        relevant = [f for f in stats.new_findings
                    if notif.severity_meets_threshold(f.cve.severity or "NONE", config.min_severity)]
        if not relevant:
            return
        # The message reads tool -> inventory -> node. Those relations are not loaded on the
        # objects from the match step, and a lazy load in async code fails (MissingGreenlet).
        relevant = await self._load_for_notification([f.id for f in relevant])
        if len(relevant) > MAX_INDIVIDUAL_NOTIFICATIONS and not config.digest_mode:
            by_sev: Dict[str, int] = {}
            hosts = set()
            for f in relevant:
                by_sev[f.cve.severity or "NONE"] = by_sev.get(f.cve.severity or "NONE", 0) + 1
                hosts.add(f.tool.inventory.name if f.tool.inventory else "?")
            lines = [f"- **{sev}**: {n}" for sev, n in sorted(by_sev.items())]
            try:
                await notif.send_gotify_message(
                    config=config,
                    title=f"[Vigilance] {len(relevant)} new findings on {len(hosts)} hosts",
                    message="\n".join(lines),
                    priority=max(notif.SEVERITY_PRIORITY.get(s, 5) for s in by_sev),
                    extras={"client::display": {"contentType": "text/markdown"}},
                )
            except Exception as exc:
                logger.warning("Summary notification failed: %s", exc)
            return
        for finding in relevant:
            try:
                await notif.notify_finding(finding, finding.tool, finding.tool.inventory, finding.cve)
            except Exception as exc:
                logger.warning("Notification failed for finding %s: %s", finding.id, exc)


async def sync_cve_source(source: str) -> dict:
    """Sync a single CVE source and re-match (manual trigger / CLI)."""
    if source not in ALL_SOURCES:
        raise ValueError(f"Unknown CVE source: {source}")
    from vigilance.database.base import async_session_maker
    async with async_session_maker() as db:
        results = await CVESyncOrchestrator(db).sync_all(sources=[source])
        return results.get(source, {})
