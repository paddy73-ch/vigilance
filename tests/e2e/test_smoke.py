"""Browser smoke test: every page loads without errors, at desktop and phone width.

Runs only with VIGILANCE_E2E=1 and Playwright + Chromium installed:
    VIGILANCE_E2E=1 pytest tests/e2e
Optional: VIGILANCE_E2E_CHROME=/path/to/chrome
"""
import asyncio
import os
import socket
import threading
import time

import pytest

pytestmark = pytest.mark.skipif(os.environ.get("VIGILANCE_E2E") != "1", reason="set VIGILANCE_E2E=1")

PAGES = ["/", "/hosts", "/vulnerabilities", "/vulnerabilities?view=cve&fix=", "/admin/sources",
         "/admin/exceptions", "/admin/settings", "/vulnerabilities/fixed", "/threats", "/admin/firewall", "/admin/actions"]


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    db_file = tmp_path_factory.mktemp("e2e") / "e2e.db"
    cfg = db_file.parent / "config.yaml"
    cfg.write_text("scan:\n  full_scan_on_start: false\n")
    url = f"sqlite+aiosqlite:///{db_file}"
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from tests.unit.test_views import _seed
    from vigilance.database.base import Base, get_db

    engine = create_async_engine(url)
    maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async def setup():
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with maker() as db:
            hosts = await _seed(db)
            return hosts["adguard"].id
    host_id = asyncio.run(setup())

    import uvicorn
    from vigilance.main import app

    async def override_get_db():
        async with maker() as session:
            yield session
            await session.commit()
    app.dependency_overrides[get_db] = override_get_db
    port = _free_port()
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="off"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(50):
        if srv.started:
            break
        time.sleep(0.1)
    yield f"http://127.0.0.1:{port}", host_id
    srv.should_exit = True
    t.join(timeout=5)
    app.dependency_overrides.clear()


@pytest.mark.parametrize("width", [1400, 400])
def test_pages_render_cleanly(server, width):
    playwright = pytest.importorskip("playwright.sync_api")
    base, host_id = server
    with playwright.sync_playwright() as p:
        kwargs = {"args": ["--no-sandbox"]}
        if os.environ.get("VIGILANCE_E2E_CHROME"):
            kwargs["executable_path"] = os.environ["VIGILANCE_E2E_CHROME"]
        browser = p.chromium.launch(**kwargs)
        page = browser.new_page(viewport={"width": width, "height": 900})
        problems, external = [], []
        page.on("pageerror", lambda e: problems.append(f"pageerror {e}"))
        page.on("console", lambda m: problems.append(f"console {m.type}: {m.text}") if m.type in ("error", "warning") else None)
        page.on("request", lambda r: external.append(r.url) if not r.url.startswith(base) else None)
        for path in PAGES + [f"/hosts/{host_id}"]:
            page.goto(base + path)
            page.wait_for_load_state("networkidle")
            overflow = page.evaluate("document.documentElement.scrollWidth > window.innerWidth + 1")
            assert not overflow, f"{path} scrolls horizontally at {width}px"
            assert page.locator("main").inner_text().strip(), f"{path} is empty"
        assert not problems, problems
        assert not external, external
        browser.close()


def test_write_action_asks_for_token_and_drawer_works(server):
    playwright = pytest.importorskip("playwright.sync_api")
    base, host_id = server
    with playwright.sync_playwright() as p:
        kwargs = {"args": ["--no-sandbox"]}
        if os.environ.get("VIGILANCE_E2E_CHROME"):
            kwargs["executable_path"] = os.environ["VIGILANCE_E2E_CHROME"]
        browser = p.chromium.launch(**kwargs)
        page = browser.new_page(viewport={"width": 1400, "height": 900})
        page.goto(base + "/")
        page.get_by_role("button", name="Jetzt scannen").click()
        page.locator("#vigilance-token-dialog").wait_for()
        page.get_by_role("button", name="Abbrechen").click()
        # host detail -> expand package -> drawer with escaped content
        page.goto(base + f"/hosts/{host_id}")
        page.locator("tr.clickable", has=page.locator(".pkg", has_text="glib2.0")).first.click()
        page.get_by_text("CVE-2024-52533").first.click()
        # the drawer shows "Lädt …" first; wait for the loaded header instead of reading it at once
        page.locator(".drawer-head", has_text="CVE-2024-52533").wait_for(timeout=10000)
        assert page.locator(".drawer a[href^='javascript']").count() == 0
        browser.close()


def test_hosts_table_sorts_by_column(server):
    playwright = pytest.importorskip("playwright.sync_api")
    base, _ = server
    with playwright.sync_playwright() as p:
        kwargs = {"args": ["--no-sandbox"]}
        if os.environ.get("VIGILANCE_E2E_CHROME"):
            kwargs["executable_path"] = os.environ["VIGILANCE_E2E_CHROME"]
        browser = p.chromium.launch(**kwargs)
        page = browser.new_page(viewport={"width": 1400, "height": 900})
        page.goto(base + "/hosts")
        names = page.locator("#hosts-table tbody tr td:first-child")
        names.first.wait_for()

        def shown():
            return [n.strip() for n in names.all_inner_texts()]

        page.locator("th button", has_text="Name").click()
        assert shown() == sorted(shown(), key=str.lower)
        assert "sort=name&dir=asc" in page.url
        page.locator("th button", has_text="Name").click()
        assert shown() == sorted(shown(), key=str.lower, reverse=True)
        assert page.locator("th[aria-sort='descending']").count() == 1
        page.reload()  # the sort is kept in the address
        names.first.wait_for()
        assert shown() == sorted(shown(), key=str.lower, reverse=True)
        page.locator("th button", has_text="Name").click()  # third click: back to "most urgent first"
        assert page.locator("th[aria-sort='ascending'], th[aria-sort='descending']").count() == 0
        assert page.url.endswith("/hosts")
        browser.close()


def test_busy_pointer_after_two_seconds(server):
    playwright = pytest.importorskip("playwright.sync_api")
    base, _ = server
    with playwright.sync_playwright() as p:
        kwargs = {"args": ["--no-sandbox"]}
        if os.environ.get("VIGILANCE_E2E_CHROME"):
            kwargs["executable_path"] = os.environ["VIGILANCE_E2E_CHROME"]
        browser = p.chromium.launch(**kwargs)
        page = browser.new_page()
        page.goto(base + "/")
        page.wait_for_load_state("networkidle")
        early, late, after, cursor = page.evaluate("""async () => {
            const root = document.documentElement;
            const done = V.busyStart();
            await new Promise((r) => setTimeout(r, 500));
            const early = root.classList.contains("busy");
            await new Promise((r) => setTimeout(r, 1800));
            const late = root.classList.contains("busy");
            const cursor = getComputedStyle(document.body).cursor;
            done();
            return [early, late, root.classList.contains("busy"), cursor];
        }""")
        assert (early, late, after, cursor) == (False, True, False, "progress")
        browser.close()


def test_ssh_off_for_all_opens_the_action_dialog(server):
    """The button on the threat page must open the action dialog (it was missing on that page)."""
    playwright = pytest.importorskip("playwright.sync_api")
    base, _ = server
    with playwright.sync_playwright() as p:
        kwargs = {"args": ["--no-sandbox"]}
        if os.environ.get("VIGILANCE_E2E_CHROME"):
            kwargs["executable_path"] = os.environ["VIGILANCE_E2E_CHROME"]
        browser = p.chromium.launch(**kwargs)
        page = browser.new_page(viewport={"width": 1400, "height": 900})
        requests = []
        page.on("request", lambda r: requests.append(r.url) if "/api/actions/preview" in r.url else None)
        page.route("**/api/threats/restrictions", lambda route: route.fulfill(json={"zoraxy_ip": None, "rows": [
            {"host": {"id": 1, "name": "ct-a", "ip": "192.0.2.10", "type": "lxc", "vmid": 110}, "proto": "tcp",
             "port": "22", "process": "systemd", "scope": "all", "docker": False, "state": "open", "internet": False,
             "sources": [], "why": "x", "keep_open": False, "pending": False, "ssh_off": True}]}))
        page.goto(base + "/threats")
        button = page.get_by_role("button", name="SSH-Dienst auf 1 Container abschalten")
        button.wait_for(timeout=10000)
        button.click()
        page.locator(".dialog-scrim:not(#vigilance-token-dialog)").wait_for(timeout=5000)
        page.wait_for_timeout(500)
        assert requests, "no preview request: the dialog did not open"
        browser.close()


def test_restrict_all_from_overview_opens_check(server):
    """/threats?restrict=all (overview button "Ports einschränken") asks for the check of all proposals."""
    playwright = pytest.importorskip("playwright.sync_api")
    base, _ = server
    with playwright.sync_playwright() as p:
        kwargs = {"args": ["--no-sandbox"]}
        if os.environ.get("VIGILANCE_E2E_CHROME"):
            kwargs["executable_path"] = os.environ["VIGILANCE_E2E_CHROME"]
        browser = p.chromium.launch(**kwargs)
        page = browser.new_page(viewport={"width": 1400, "height": 900})
        previews = []
        page.on("request", lambda r: previews.append(r.url) if "/api/firewall/preview" in r.url else None)
        page.route("**/api/threats/restrictions", lambda route: route.fulfill(json={"zoraxy_ip": None, "rows": [
            {"host": {"id": 1, "name": "ct-a", "ip": "192.0.2.10", "type": "lxc", "vmid": 110}, "proto": "tcp",
             "port": "8080", "process": "node", "scope": "all", "docker": False, "state": "open", "internet": False,
             "sources": ["192.0.2.0/24"], "why": "x", "keep_open": False, "pending": False, "ssh_off": False}]}))
        page.goto(base + "/threats?restrict=all")
        page.wait_for_timeout(2500)
        assert previews, "the check was not started"
        assert "restrict=all" not in page.url  # no second start on reload
        browser.close()


def test_overview_button_waits_for_next_scan(server):
    """After an action the button stays grey until a scan has finished after it."""
    playwright = pytest.importorskip("playwright.sync_api")
    base, _ = server
    with playwright.sync_playwright() as p:
        kwargs = {"args": ["--no-sandbox"]}
        if os.environ.get("VIGILANCE_E2E_CHROME"):
            kwargs["executable_path"] = os.environ["VIGILANCE_E2E_CHROME"]
        browser = p.chromium.launch(**kwargs)
        page = browser.new_page(viewport={"width": 1400, "height": 900})
        page.route("**/api/threats/restrictions", lambda route: route.fulfill(json={"zoraxy_ip": None, "rows": [
            {"host": {"id": 1, "name": "ct-a", "ip": "192.0.2.10", "type": "lxc", "vmid": 110}, "proto": "tcp",
             "port": "22", "process": "systemd", "scope": "all", "docker": False, "state": "open", "internet": False,
             "sources": [], "why": "x", "keep_open": False, "pending": False, "ssh_off": True}]}))
        page.route("**/api/actions?limit=100", lambda route: route.fulfill(json={"busy": False, "runs": [
            {"id": 9, "kind": "ssh_off", "status": "ok", "created_at": "2999-01-01T00:00:00Z"}]}))
        page.goto(base + "/")
        btn = page.get_by_role("button", name="SSH-Dienst abschalten")
        btn.wait_for(timeout=10000)
        page.wait_for_timeout(1000)
        assert btn.is_disabled()
        assert page.get_by_text("wartet auf den nächsten Scan").count() >= 1
        browser.close()


def test_back_to_overview_after_confirm(server):
    """Started from the overview: confirming the last change in its trial period returns there."""
    playwright = pytest.importorskip("playwright.sync_api")
    base, _ = server
    with playwright.sync_playwright() as p:
        kwargs = {"args": ["--no-sandbox"]}
        if os.environ.get("VIGILANCE_E2E_CHROME"):
            kwargs["executable_path"] = os.environ["VIGILANCE_E2E_CHROME"]
        browser = p.chromium.launch(**kwargs)
        page = browser.new_page(viewport={"width": 1400, "height": 900})
        state = {"pending": True}
        change = {"id": 7, "inventory_id": 1, "host_name": "ct-a", "vmid": 110, "status": "pending",
                  "plan": {"allow": []}, "created_at": "2026-12-03T17:00:00Z", "deadline_at": "2999-01-01T00:00:00Z"}

        def changes(route):
            route.fulfill(json={"changes": [change] if state["pending"] else []})

        def confirm(route):
            state["pending"] = False
            route.fulfill(json={**change, "status": "confirmed"})
        page.route("**/api/firewall/changes", changes)
        page.route("**/api/firewall/changes/7/confirm", confirm)
        page.goto(base + "/threats")
        page.evaluate("sessionStorage.setItem('vigilance-return-overview', '1')")
        page.get_by_role("button", name="Behalten").first.click()
        page.wait_for_url(base + "/", timeout=8000)
        browser.close()


def test_host_page_reverts_last_firewall_change(server):
    playwright = pytest.importorskip("playwright.sync_api")
    base, host_id = server
    with playwright.sync_playwright() as p:
        kwargs = {"args": ["--no-sandbox"]}
        if os.environ.get("VIGILANCE_E2E_CHROME"):
            kwargs["executable_path"] = os.environ["VIGILANCE_E2E_CHROME"]
        browser = p.chromium.launch(**kwargs)
        page = browser.new_page(viewport={"width": 1400, "height": 900})
        reverted = []
        change = {"id": 22, "inventory_id": host_id, "host_name": "adguard", "status": "confirmed",
                  "plan": {"allow": [{"proto": "tcp", "port": "8000", "sources": ["192.168.192.101"]}]},
                  "created_at": "2026-12-03T12:56:25Z"}
        page.route("**/api/firewall/changes", lambda r: r.fulfill(json={"changes": [] if reverted else [change]}))

        def revert(route):
            reverted.append(route.request.url)
            route.fulfill(json={**change, "status": "reverted"})
        page.route("**/api/firewall/changes/22/revert*", revert)
        page.goto(base + f"/hosts/{host_id}")
        page.get_by_text("tcp/8000 nur aus 192.168.192.101").wait_for(timeout=10000)
        page.get_by_role("button", name="Zurücknehmen").click()
        page.wait_for_timeout(1000)
        assert reverted and page.get_by_text("Firewall-Änderung durch Vigilance").count() == 0
        browser.close()


def test_action_history_undo_opens_opposite_action(server):
    """"Rückgängig" in Verwaltung › Aktionen opens the preview of the opposite action for that host."""
    playwright = pytest.importorskip("playwright.sync_api")
    base, host_id = server
    with playwright.sync_playwright() as p:
        kwargs = {"args": ["--no-sandbox"]}
        if os.environ.get("VIGILANCE_E2E_CHROME"):
            kwargs["executable_path"] = os.environ["VIGILANCE_E2E_CHROME"]
        browser = p.chromium.launch(**kwargs)
        page = browser.new_page(viewport={"width": 1400, "height": 900})
        run = {"id": 7, "batch_id": "b", "host_id": host_id, "host": "adguard", "kind": "ssh_off", "status": "ok",
               "commands": [], "skipped": [], "exit_code": 0, "created_by": "admin", "created_at": "2026-12-08T06:00:00Z",
               "snapshot": None, "snapshot_requested": False, "started_at": None, "finished_at": None,
               "undo_kind": "ssh_on", "undone_by": None}
        upgrade = {**run, "id": 6, "kind": "full_upgrade", "undo_kind": None}
        page.route("**/api/actions?limit=100", lambda r: r.fulfill(json={"busy": False, "runs": [run, upgrade]}))
        previews = []

        def preview(route):
            previews.append(route.request.post_data_json)
            route.fulfill(json={"kind": "ssh_on", "busy": False, "parallel": 4, "backup_storage": None, "hosts": []})
        page.route("**/api/actions/preview", preview)
        page.goto(base + "/admin/actions")
        buttons = page.get_by_role("button", name="Rückgängig")
        buttons.first.wait_for(timeout=10000)
        assert buttons.count() == 1  # only the SSH action, not the upgrade
        buttons.first.click()
        page.get_by_text("SSH-Dienst einschalten: adguard").wait_for(timeout=10000)
        assert previews == [{"kind": "ssh_on", "host_ids": [host_id]}]
        browser.close()


def test_row_buttons_side_by_side(server):
    """Firewall-Änderungen like Aktionen: "Rückgängig" and "Details" on one line, even with long rules."""
    playwright = pytest.importorskip("playwright.sync_api")
    base, host_id = server
    with playwright.sync_playwright() as p:
        kwargs = {"args": ["--no-sandbox"]}
        if os.environ.get("VIGILANCE_E2E_CHROME"):
            kwargs["executable_path"] = os.environ["VIGILANCE_E2E_CHROME"]
        browser = p.chromium.launch(**kwargs)
        page = browser.new_page(viewport={"width": 1400, "height": 900})
        src = ["10.6.0.0/24", "192.168.192.0/24"]
        change = {"id": 29, "inventory_id": host_id, "host_name": "netalertx", "guest_type": "lxc", "vmid": 124,
                  "status": "confirmed", "created_by": "api-token", "created_at": "2026-12-04T00:31:00Z",
                  "plan": {"allow": [{"proto": "tcp", "port": "20211", "sources": src},
                                     {"proto": "tcp", "port": "20212", "sources": src}]},
                  "rules_before": 0, "options_before": {}, "nets_changed": [], "message": None}
        page.route("**/api/firewall/changes", lambda r: r.fulfill(json={"changes": [change]}))
        page.goto(base + "/admin/firewall")
        undo = page.get_by_role("button", name="Rückgängig")
        undo.wait_for(timeout=10000)
        a, b = undo.bounding_box(), page.get_by_role("button", name="Details").bounding_box()
        assert abs(a["y"] - b["y"]) < 2 and a["x"] < b["x"]
        page.screenshot(path="/tmp/fw.png")
        browser.close()
