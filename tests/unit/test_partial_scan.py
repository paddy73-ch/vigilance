"""After an action only the changed hosts are read again."""
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vigilance.core.scheduler import scan_type_for
from vigilance.database import crud
from vigilance.discovery.orchestrator import DiscoveryOrchestrator, ScanResult


def test_scan_type():
    assert scan_type_for(False) == "incremental"
    assert scan_type_for(True) == "full"
    assert scan_type_for(False, [3]) == "hosts"
    assert scan_type_for(True, [3]) == "hosts"
    assert scan_type_for(True, []) == "full"


@pytest.mark.asyncio
async def test_only_selected_hosts_are_fetched(any_engine, monkeypatch):
    maker = async_sessionmaker(any_engine, class_=AsyncSession, expire_on_commit=False)
    async with maker() as db:
        node = await crud.create_proxmox_node(db, name="pve", url="x", token_id="t", token_secret="s")
        invs = [await crud.upsert_inventory(db, proxmox_node_id=node.id, vmid=v, name=f"g{v}", type="lxc",
                                            status="running") for v in (100, 101, 102)]
        await db.commit()
        fetched, saved = [], []

        async def fake_fetch(self, ssh_config, inv_type, vmid, node_name, autoinstall):
            fetched.append(vmid)
            return {}

        async def fake_save(self, inventory, data, scan_run_id, result):
            saved.append(inventory.vmid)

        async def autoinstall(db):
            return False
        monkeypatch.setattr(DiscoveryOrchestrator, "_fetch", fake_fetch)
        monkeypatch.setattr(DiscoveryOrchestrator, "_save_fetched", fake_save)
        from vigilance.discovery import keyinstall
        monkeypatch.setattr(keyinstall, "autoinstall_enabled", autoinstall)

        for only, expected in ((None, [100, 101, 102]), ({invs[1].id}, [101])):
            fetched.clear(), saved.clear()
            orch = DiscoveryOrchestrator(db)
            orch.only_hosts = only
            orch._pending = [(i, {"x": 1}, "pve") for i in invs]
            result = ScanResult(nodes_scanned=3)
            await orch._run_pending(1, result)
            assert sorted(fetched) == expected and sorted(saved) == expected
            assert result.nodes_scanned == len(expected)
