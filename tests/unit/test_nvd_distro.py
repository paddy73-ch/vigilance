"""NVD only knows upstream versions: on Debian/Alpine packages (with OSV data) its matches are not_affected."""
import json

import pytest
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from vigilance.cve import sync as sync_mod
from vigilance.cve.findings import match_findings
from vigilance.database import crud
from vigilance.database.models import DiscoveredTool, VulnerabilityFinding


async def _setup(db, package_manager):
    node = await crud.create_proxmox_node(db, name="pve", url="x", token_id="t", token_secret="s")
    inv = await crud.upsert_inventory(db, proxmox_node_id=node.id, vmid=101, name="ct", type="lxc", status="running",
                                      os_id="debian", os_version_id="13")
    await crud.upsert_discovered_tool(db, inventory_id=inv.id, source_type="ssh_pkg", tool_name="curl",
                                      detected_version="8.14.1-2+deb13u7", package_manager=package_manager,
                                      source_name="curl", source_version="8.14.1-2+deb13u7")
    await crud.upsert_cve_entry(db, cve_id="CVE-2026-3784", source="nvd", affected_ranges=json.dumps([
        {"type": "CPE", "introduced": "7.7", "fixed": "8.19.0", "repo": "cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*"}]))
    await db.commit()
    return (await db.execute(select(DiscoveredTool).options(selectinload(DiscoveredTool.inventory)))).scalars().all()


@pytest.mark.asyncio
@pytest.mark.parametrize("package_manager, osv_on, expected", [
    ("dpkg", True, "not_affected"),   # Debian backports fixes; OSV has Debian's own answer
    ("dpkg", False, "open"),          # OSV off: NVD is all there is
    (None, True, "open"),             # not a distro package (e.g. own binary)
])
async def test_nvd_on_distro_package(db_session, monkeypatch, package_manager, osv_on, expected):
    real = sync_mod._source_enabled
    monkeypatch.setattr(sync_mod, "_source_enabled", lambda s: osv_on if s == "osv" else real(s))
    tools = await _setup(db_session, package_manager)
    await match_findings(db_session, tools, {}, {"nvd"})
    await db_session.commit()
    f = (await db_session.execute(select(VulnerabilityFinding))).scalars().all()
    assert [x.status for x in f] == [expected]
    assert json.loads(f[0].match_details).get("distro_data", False) is (expected == "not_affected")
