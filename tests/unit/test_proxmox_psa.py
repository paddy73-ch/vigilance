"""Proxmox security advisories (proxmoxcve.com feed): parsing, sync and matching."""
import pytest
from sqlalchemy import select

from vigilance.cve import proxmox_psa as px
from vigilance.database import crud
from vigilance.database.models import CVEEntry, VulnerabilityFinding


def _item(title, link_id, body, date="Tue, 22 Dec 2026 23:00:00 +0000"):
    return (f"<item><title>{title}</title><link>https://proxmoxcve.com/de/psa/{link_id}</link>"
            f"<guid isPermaLink=\"false\">{link_id}@de</guid><pubDate>{date}</pubDate>"
            f"<description>{body}</description></item>")


# Shortened from the real feed (same structure)
FEED = ("<?xml version='1.0'?><rss version='2.0'><channel><title>Proxmox CVE</title>"
        + _item("[PVE] PSA-2026-00148-1: QEMU guest to host escape via vhost-net", "PSA-2026-00148-1",
                "CVSS: 8.2 Hoch\nPakete: pve-qemu-kvm\nBehoben: - pve-qemu-kvm &gt;= 11.1.3-5")
        + _item("[PMG] PSA-2026-00146-1: PMG: local privilege escalation", "PSA-2026-00146-1",
                "Pakete: pmg-api\nBehoben: - pmg-api &gt;= 9.1.12")
        + _item("[PVE] PSA-2026-00144-1: spiceterm and vncterm code execution", "PSA-2026-00144-1",
                "CVSS: 9.9 Kritisch\nPakete: spiceterm, vncterm\nBehoben: - spiceterm &gt;= 3.4.3 - vncterm &gt;= 1.9.3")
        + _item("[PMG] PSA-2026-00120-1: pmg-gui", "PSA-2026-00120-1",
                "Pakete: pmg-gui, pmg-api\nBehoben: - pmg-gui (&gt;= 5.2.4) - pmg-api (&gt;= 9.1.8)")
        + _item("[PVE] PSA-2026-00103-1: Pre-auth root RCE via nfsd", "PSA-2026-00103-1",
                "CVSS: 9.8 Kritisch\nPakete: proxmox-kernel-7.0, proxmox-kernel-7.3\n"
                "Behoben: - proxmox-kernel-7.0.14-30-pve (or later, for the default 7.0 kernel series) "
                "- proxmox-kernel-7.3.3-1-pve (or later, for the opt-in 7.3 kernel series)")
        + _item("no psa id", "x", "ignored")
        + "</channel></rss>")


def test_parse_fixes():
    assert px.parse_fixes("- qemu-server >= 9.2.16 - pve-container >= 6.1.21") == [
        ("qemu-server", "9.2.16"), ("pve-container", "6.1.21")]
    assert px.parse_fixes("pmg-api >= 9.1.6") == [("pmg-api", "9.1.6")]
    assert px.parse_fixes("- pmg-gui (>= 5.2.4) - pmg-api (>= 9.1.8)") == [("pmg-gui", "5.2.4"), ("pmg-api", "9.1.8")]
    assert px.parse_fixes("- rrdcached >= 1.7.2-4.2+pve5") == [("rrdcached", "1.7.2-4.2+pve5")]
    assert px.parse_fixes("- proxmox-kernel-7.0.14-30-pve (or later, for the default 7.0 kernel series)") == []


def test_parse_feed():
    a = {x.cve_id: x for x in px.parse_feed(FEED)}
    assert set(a) == {"PSA-2026-00148-1", "PSA-2026-00146-1", "PSA-2026-00144-1", "PSA-2026-00120-1", "PSA-2026-00103-1"}
    q = a["PSA-2026-00148-1"]
    assert q.source == "proxmox" and q.severity == "HIGH" and q.cvss_score == 8.2
    assert q.title == "QEMU guest to host escape via vhost-net"
    assert [(r.repo, r.introduced, r.fixed, r.type) for r in q.affected_ranges] == [
        ("pve-qemu-kvm", "11~", "11.1.3-5", "DEBIAN")]
    assert a["PSA-2026-00146-1"].severity is None
    assert [r.repo for r in a["PSA-2026-00144-1"].affected_ranges] == ["spiceterm", "vncterm"]
    assert [r.fixed for r in a["PSA-2026-00120-1"].affected_ranges] == ["5.2.4", "9.1.8"]
    kernel = a["PSA-2026-00103-1"]
    assert kernel.affected_ranges == [] and kernel.raw_data["unparsed"] and kernel.severity == "CRITICAL"
    assert px.summary(list(a.values())).startswith("5 Advisories, 4 mit Fix-Version") and "PSA-2026-00103-1" in px.summary(list(a.values()))


async def _host(db, packages):
    node = await crud.create_proxmox_node(db, name="pve", url="x", token_id="t", token_secret="s")
    inv = await crud.upsert_inventory(db, proxmox_node_id=node.id, vmid=0, name="pve", type="host", status="running",
                                      os_id="debian", os_version_id="13")
    for name, version in packages:
        await crud.upsert_discovered_tool(db, inventory_id=inv.id, source_type="ssh_pkg", tool_name=name,
                                          detected_version=version, package_manager="dpkg",
                                          source_name=name, source_version=version)
    await db.commit()


@pytest.mark.asyncio
async def test_sync_matches_installed_proxmox_packages(monkeypatch, db_session):
    from vigilance.cve import sync as sync_mod
    db = db_session
    await _host(db, [("pve-qemu-kvm", "10.0.2-4"),      # older series than the fix (11): not reported
                     ("pmg-api", "9.1.10"),              # < 9.1.12: affected
                     ("vncterm", "1.9.3"),               # == fix: not affected
                     ("spiceterm", "3.4.2"),             # < 3.4.3: affected
                     ("pmg-gui", "5.2.5")])              # >= 5.2.4, and pmg-api 9.1.10 >= 9.1.8: not affected

    async def fake_fetch():
        return px.parse_feed(FEED)
    monkeypatch.setattr(sync_mod.proxmox_mod, "fetch_advisories", fake_fetch)
    results = await sync_mod.CVESyncOrchestrator(db).sync_all(sources=["proxmox"])
    assert results["proxmox"]["status"] == "success"
    rows = (await db.execute(select(CVEEntry.cve_id, VulnerabilityFinding.status, VulnerabilityFinding.fixed_version)
                             .join(VulnerabilityFinding, VulnerabilityFinding.cve_entry_id == CVEEntry.id))).all()
    assert {(r[0], r[2]) for r in rows if r[1] == "open"} == {
        ("PSA-2026-00146-1", "9.1.12"), ("PSA-2026-00144-1", "3.4.3")}
    st = await crud.get_sync_status(db, "proxmox")
    assert st.status == "success" and st.error_message.startswith("5 Advisories")


@pytest.mark.asyncio
async def test_sync_skipped_without_proxmox_packages(monkeypatch, db_session):
    from vigilance.cve import sync as sync_mod
    db = db_session
    await _host(db, [("curl", "8.14.1-2")])

    async def boom():
        raise AssertionError("must not be fetched")
    monkeypatch.setattr(sync_mod.proxmox_mod, "fetch_advisories", boom)
    results = await sync_mod.CVESyncOrchestrator(db).sync_all(sources=["proxmox"])
    assert results["proxmox"]["status"] == "skipped"
