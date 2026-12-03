"""Snapshot feature check: bind mounts and storage without snapshots are found before anything runs."""
from types import SimpleNamespace

import pytest

from vigilance.actions import snapshots


class FakeClient:
    def __init__(self, has, cfg):
        self.has, self.cfg, self.calls = has, cfg, []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def _request(self, method, path, **kw):
        self.calls.append((method, path, kw))
        return {"data": {"hasFeature": self.has}}

    async def get_lxc_config(self, node, vmid):
        return self.cfg


@pytest.mark.asyncio
@pytest.mark.parametrize("has, cfg, expected", [
    (1, {}, (True, None)),
    (0, {"rootfs": "local-lvm:vm-101-disk-0,size=15G", "mp0": "/var/log/pveproxy,mp=/var/log/pveproxy,ro=1"},
     (False, "Bind-Mount /var/log/pveproxy (Verzeichnis des Proxmox-Hosts) lässt keinen Snapshot zu")),
    (0, {"rootfs": "local:101/vm-101-disk-0.raw"}, (False, "der Speicher des Gasts unterstützt keine Snapshots")),
])
async def test_can_snapshot(monkeypatch, has, cfg, expected):
    client = FakeClient(has, cfg)
    monkeypatch.setattr(snapshots, "ProxmoxClient", lambda node: client)
    node, inv = SimpleNamespace(name="pve"), SimpleNamespace(type="lxc", vmid=101, name="entry-stack")
    assert await snapshots.can_snapshot(node, inv) == expected
    assert client.calls[0][1].endswith("/lxc/101/feature") and client.calls[0][2]["params"] == {"feature": "snapshot"}


@pytest.mark.asyncio
async def test_can_snapshot_unknown_on_error(monkeypatch):
    def boom(node):
        raise RuntimeError("no api")
    monkeypatch.setattr(snapshots, "ProxmoxClient", boom)
    assert await snapshots.can_snapshot(SimpleNamespace(name="pve"), SimpleNamespace(type="lxc", vmid=1, name="x")) == (None, None)


@pytest.mark.asyncio
async def test_start_batch_without_snapshot_for_some(db_session, monkeypatch):
    from sqlalchemy import select
    from vigilance.actions import runner
    from vigilance.database import crud
    from vigilance.database.models import ActionRun
    node = await crud.create_proxmox_node(db_session, name="pve-s", url="x", token_id="t", token_secret="s")
    a = await crud.upsert_inventory(db_session, proxmox_node_id=node.id, vmid=170, name="a", type="lxc", status="running")
    b = await crud.upsert_inventory(db_session, proxmox_node_id=node.id, vmid=171, name="b", type="lxc", status="running")
    await db_session.commit()

    async def fake_plan(db, inv, kind):
        return {"blocked": None, "commands": ["true"], "skipped": []}

    async def no_exec(batch_id):
        return None
    monkeypatch.setattr(runner, "plan", fake_plan)
    monkeypatch.setattr(runner, "_execute", no_exec)
    batch = await runner.start_batch(db_session, [a, b], "ssh_off", "u", snapshot=True, no_snapshot={b.id})
    runs = {r.host_name: r.snapshot_requested for r in (await db_session.execute(
        select(ActionRun).where(ActionRun.batch_id == batch))).scalars()}
    assert runs == {"a": True, "b": False}
