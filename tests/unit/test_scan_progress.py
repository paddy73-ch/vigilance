"""Scan duration: progress shown while a scan runs, steps stored on the run, NVD only fetches changes."""
import json
from datetime import datetime, timedelta

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from tests.unit.test_views import AUTH, client  # noqa: F401  (fixture)
from vigilance.core import progress
from vigilance.cve import nvd
from vigilance.cve import sync as sync_mod
from vigilance.database import crud
from vigilance.database.models import ScanRun


def test_progress_steps_and_hosts():
    progress.start(7)
    progress.begin("hosts", "3 Hosts")
    progress.hosts_queued(3)
    progress.host_started("adguard")
    snap = progress.snapshot()
    assert snap["run_id"] == 7 and [c["key"] for c in snap["current"]] == ["hosts"]
    assert snap["hosts"] == {"total": 3, "done": 0, "running": ["adguard"]}
    progress.host_done("adguard")
    progress.end("hosts")
    with pytest.raises(RuntimeError):
        with progress.step("nvd"):
            raise RuntimeError("boom")
    steps = progress.finish()
    assert [s["key"] for s in steps] == ["hosts", "nvd"]
    assert steps[0]["seconds"] is not None and steps[1]["failed"] is True
    assert "started_at" not in steps[0]
    assert progress.snapshot() is None
    assert progress.summary(steps).startswith("hosts ")


@pytest.mark.asyncio
async def test_progress_endpoint(client):  # noqa: F811
    assert (await client.get("/api/scans/progress")).json() == {"running": False}
    progress.start(3)
    progress.begin("osv")
    try:
        d = (await client.get("/api/scans/progress")).json()
        assert d["running"] and d["run_id"] == 3 and d["current"][0]["label"] == "OSV abgleichen"
    finally:
        progress.finish()


@pytest.mark.asyncio
async def test_scan_log_and_last_duration(client, any_engine):  # noqa: F811
    maker = async_sessionmaker(any_engine, class_=AsyncSession, expire_on_commit=False)
    start = datetime.utcnow() - timedelta(minutes=10)
    async with maker() as db:
        db.add(ScanRun(scan_type="incremental", status="completed", started_at=start,
                       completed_at=start + timedelta(seconds=312),
                       phases=json.dumps([{"key": "nvd", "label": "NVD abgleichen", "seconds": 250.0, "detail": None}])))
        db.add(ScanRun(scan_type="incremental", status="running", started_at=datetime.utcnow()))
        await db.commit()
    runs = (await client.get("/api/scans")).json()
    done = next(r for r in runs if r["status"] == "completed")
    assert done["duration_seconds"] == 312.0 and done["phases"][0]["key"] == "nvd"
    ov = (await client.get("/api/overview")).json()
    assert ov["last_scan"]["status"] == "running" and ov["last_completed_scan"]["seconds"] == 312
    async with maker() as db:
        assert await crud.fail_running_scans(db, "Neustart") == 1
        await db.commit()
    assert (await client.get("/admin/scans")).status_code == 200


@pytest.fixture
def no_sleep(monkeypatch):
    async def fake_sleep(s):
        pass
    monkeypatch.setattr(nvd.asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(nvd, "_last_request", 0.0)
    monkeypatch.setattr(nvd.settings, "nvd_api_key", "", raising=False)


@pytest.mark.asyncio
async def test_nvd_incremental_window(no_sleep):
    seen = []

    def handler(request):
        seen.append(dict(request.url.params))
        return httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})
    c = nvd.NVDClient()
    c.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    since = datetime(2026, 12, 7, 19, 0, 0)
    try:
        assert await c.fetch_recent_cves(30, modified_since=since) == []
    finally:
        await c.close()
    assert seen[0]["lastModStartDate"] == "2026-12-07T18:00:00.000+00:00" and "lastModEndDate" in seen[0]


@pytest.mark.asyncio
async def test_nvd_incremental_rejected_is_not_a_key_problem(no_sleep, monkeypatch):
    monkeypatch.setattr(nvd, "KEY_REJECTED", False)
    c = nvd.NVDClient()
    c.client = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(404)),
                                 headers={"apiKey": "k"})
    try:
        with pytest.raises(nvd.IncrementalRejected):
            await c.fetch_recent_cves(30, modified_since=datetime.utcnow())
    finally:
        await c.close()
    assert nvd.KEY_REJECTED is False


@pytest.mark.asyncio
async def test_nvd_plan_full_then_incremental(any_engine, monkeypatch):
    monkeypatch.setattr(sync_mod.settings, "cve_sync", None, raising=False)
    maker = async_sessionmaker(any_engine, class_=AsyncSession, expire_on_commit=False)
    async with maker() as db:
        orch = sync_mod.CVESyncOrchestrator(db)
        names = {"curl", "openssl"}
        plan = await orch._nvd_plan(names)
        assert plan["since"] is None  # nothing recorded yet: full pass
        await orch._nvd_done(plan, names)
        plan2 = await orch._nvd_plan(names)
        assert plan2["since"] == plan["started"]  # changes since the last run only
        await orch._nvd_done(plan2, names)
        # a package the last full pass did not filter for -> full pass again
        assert (await orch._nvd_plan(names | {"nginx"}))["since"] is None
        # a full pass older than a week -> full pass again
        await crud.set_setting(db, sync_mod.NVD_FULL_AT, (datetime.utcnow() - timedelta(days=8)).isoformat())
        assert (await orch._nvd_plan(names))["since"] is None


@pytest.mark.asyncio
async def test_nvd_skipped_within_interval_and_after_error(any_engine, monkeypatch):
    monkeypatch.setattr(sync_mod.settings, "cve_sync", None, raising=False)
    maker = async_sessionmaker(any_engine, class_=AsyncSession, expire_on_commit=False)
    async with maker() as db:
        orch = sync_mod.CVESyncOrchestrator(db)
        assert await orch._nvd_skip(forced=False) is None  # never synced
        now = datetime.utcnow()
        await crud.update_sync_status(db, "nvd", status="success", last_sync_at=now, last_success_at=now)
        skip = await orch._nvd_skip(forced=False)
        assert skip["status"] == "success" and skip["skipped"]
        assert await orch._nvd_skip(forced=True) is None  # the button always runs
        old = now - timedelta(hours=25)
        await crud.update_sync_status(db, "nvd", status="success", last_sync_at=old, last_success_at=old)
        assert await orch._nvd_skip(forced=False) is None
        await crud.update_sync_status(db, "nvd", status="error", last_sync_at=now - timedelta(minutes=10))
        assert (await orch._nvd_skip(forced=False))["status"] == "error"
        await crud.update_sync_status(db, "nvd", status="error", last_sync_at=now - timedelta(hours=2))
        assert await orch._nvd_skip(forced=False) is None


@pytest.mark.asyncio
async def test_nvd_budget_stops_a_slow_pass(no_sleep):
    def handler(request):
        return httpx.Response(200, json={"totalResults": 100000, "vulnerabilities": []})
    c = nvd.NVDClient()
    c.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(nvd.BudgetExceeded):
            await c.fetch_recent_cves(30, budget=-1)
    finally:
        await c.close()
