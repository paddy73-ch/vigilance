import json
from datetime import datetime, timedelta

import pytest
from sqlalchemy import update

from vigilance.core import weekly_report as wr
from vigilance.database import crud
from vigilance.database.models import VulnerabilityFinding

NOW = datetime(2026, 12, 28, 7, 0)


def test_format_report():
    t = wr.format_report({"HIGH": 2, "CRITICAL": 1}, 2, 3, 4, ["a", "b"], NOW)
    assert "Offen: 3 Befunde (1 critical, 2 high), davon 2 mit Fix." in t
    assert "3 neu, 4 behoben" in t and "Neustart nötig: a, b." in t
    assert "Kein Host wartet" in wr.format_report({}, 0, 0, 0, [], NOW)


@pytest.mark.asyncio
async def test_collect_counts(db_session):
    db = db_session
    node = await crud.create_proxmox_node(db, name="pve", url="https://pve:8006", token_id="t", token_secret="s")
    ex = {"supported": True, "root": True, "restart": {"reboot": True, "packages": [], "kernel": None, "stale": []}}
    inv = await crud.upsert_inventory(db, proxmox_node_id=node.id, vmid=110, name="vm1", type="qemu", status="running",
                                      removal_check=json.dumps({"exposure": ex}))
    tool = await crud.upsert_discovered_tool(db, inventory_id=inv.id, source_type="ssh_pkg", tool_name="x",
                                             detected_version="1", package_manager="dpkg")
    c1 = await crud.upsert_cve_entry(db, cve_id="CVE-1", source="osv", severity="HIGH")
    c2 = await crud.upsert_cve_entry(db, cve_id="CVE-2", source="osv", severity="LOW")
    db.add(VulnerabilityFinding(discovered_tool_id=tool.id, cve_entry_id=c1.id, status="open", fix_available=True,
                                first_seen_at=NOW - timedelta(days=1)))
    db.add(VulnerabilityFinding(discovered_tool_id=tool.id, cve_entry_id=c2.id, status="fixed",
                                first_seen_at=NOW - timedelta(days=30), resolved_at=NOW - timedelta(days=2)))
    await db.commit()
    text = await wr.collect(db, NOW)
    assert "Offen: 1 Befunde (1 high), davon 1 mit Fix." in text
    assert "1 neu, 1 behoben" in text and "Neustart nötig: vm1." in text
