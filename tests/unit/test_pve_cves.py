import json

import pytest

from vigilance.database import crud
from vigilance.database.models import DiscoveredTool
from vigilance.discovery import pve_cves as pc


def cpe(**kw):
    return {"vulnerable": True, "criteria": "cpe:2.3:a:proxmox:virtual_environment:*:*:*:*:*:*:*:*", **kw}


def cve(cid, matches, score=7.5):
    return {"cve": {"id": cid, "descriptions": [{"lang": "en", "value": "text"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score, "baseSeverity": "HIGH"}}]},
                    "configurations": [{"nodes": [{"cpeMatch": matches}]}]}}


def test_applies_ranges():
    m = cpe(versionStartIncluding="8.0", versionEndExcluding="8.4.2")
    assert pc.applies("8.4.1", m) is True
    assert pc.applies("8.4.2", m) is False
    assert pc.applies("7.9", m) is False
    assert pc.applies("9.0.1", cpe(versionEndIncluding="9.0.1")) is True
    assert pc.applies("9.0.2", cpe(versionEndIncluding="9.0.1")) is False
    assert pc.applies("8.4.1", cpe()) is None  # no bounds: cannot be told
    assert pc.applies("", m) is None
    assert pc.applies("8.4.1", {**m, "vulnerable": False}) is False


def test_exact_version_match():
    m = {"vulnerable": True, "criteria": "cpe:2.3:a:proxmox:virtual_environment:8.4.1:*:*:*:*:*:*:*"}
    assert pc.applies("8.4.1", m) is True and pc.applies("8.4.2", m) is False


def test_parse_cves_sorted_and_filtered():
    data = {"vulnerabilities": [
        cve("CVE-1", [cpe(versionEndExcluding="8.0")]),           # fixed long ago: dropped
        cve("CVE-2", [cpe(versionEndExcluding="9.1")], 5.0),      # affected
        cve("CVE-3", [cpe()], 9.0),                               # unclear
        cve("CVE-4", [cpe(versionEndExcluding="9.5")], 8.0),      # affected, higher score first
    ]}
    out = pc.parse_cves(data, "9.0.3-1")
    assert [(c["id"], c["state"]) for c in out] == [("CVE-4", "affected"), ("CVE-2", "affected"), ("CVE-3", "unclear")]


@pytest.mark.asyncio
async def test_refresh_stores_state(db_session, monkeypatch):
    db = db_session
    node = await crud.create_proxmox_node(db, name="pve", url="https://pve:8006", token_id="t", token_secret="s")
    inv = await crud.upsert_inventory(db, proxmox_node_id=node.id, vmid=0, name="pve", type="node", status="running")
    await crud.upsert_discovered_tool(db, inventory_id=inv.id, source_type="ssh_pkg", tool_name="pve-manager",
                                      detected_version="9.0.3", package_manager="dpkg")
    await db.commit()

    async def fake(_cpe):
        assert _cpe == pc.CPE
        return {"vulnerabilities": [cve("CVE-9", [cpe(versionEndExcluding="9.1")])]}
    monkeypatch.setattr("vigilance.discovery.router.nvd_fetch", fake)
    monkeypatch.setattr("vigilance.cve.sync._source_enabled", lambda s: True)
    st = await pc.refresh(db)
    assert st["version"] == "9.0.3" and [c["id"] for c in st["cves"]] == ["CVE-9"]
    assert json.loads(await crud.get_setting(db, pc.STATE_KEY))["cves"][0]["kev"] is False


@pytest.mark.asyncio
async def test_refresh_without_node_does_nothing(db_session):
    assert await pc.refresh(db_session) == {"configured": False}
