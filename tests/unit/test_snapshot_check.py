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

    async def fake_plan(db, inv, kind, packages=None):
        return {"blocked": None, "commands": ["true"], "skipped": []}

    async def no_exec(batch_id):
        return None
    monkeypatch.setattr(runner, "plan", fake_plan)
    monkeypatch.setattr(runner, "_execute", no_exec)
    batch = await runner.start_batch(db_session, [a, b], "ssh_off", "u", snapshot=True, no_snapshot={b.id})
    runs = {r.host_name: r.snapshot_requested for r in (await db_session.execute(
        select(ActionRun).where(ActionRun.batch_id == batch))).scalars()}
    assert runs == {"a": True, "b": False}


@pytest.mark.asyncio
@pytest.mark.parametrize("storage", ["nfsDS716", None])
async def test_backup_uses_vzdump_without_pruning(monkeypatch, storage):
    class C(FakeClient):
        async def _request(self, method, path, **kw):
            self.calls.append((method, path, kw))
            return {"data": "UPID:pve:1"}
    client = C(0, {})

    async def done(c, node, upid, timeout=0):
        return True, "OK"
    monkeypatch.setattr(snapshots, "ProxmoxClient", lambda node: client)
    monkeypatch.setattr(snapshots, "_wait", done)
    ok, why = await snapshots.backup(SimpleNamespace(name="pve"), SimpleNamespace(type="lxc", vmid=101, name="e"), storage)
    method, path, kw = client.calls[0]
    assert ok and why is None and method == "POST" and path.endswith("/nodes/pve/vzdump")
    assert kw["data"]["vmid"] == "101" and kw["data"]["remove"] == "0"
    assert kw["data"].get("storage") == storage
    # Proxmox: notes-template "requires => storage"
    assert ("notes-template" in kw["data"]) is bool(storage)


def test_reason_shows_proxmox_parameter_errors():
    exc = Exception('{"message":"Parameter verification failed.\\n","errors":{"notes-template":"missing property - \'storage\' is required"}}')
    assert snapshots._reason(exc) == "notes-template: missing property - 'storage' is required"


@pytest.mark.asyncio
async def test_run_falls_back_to_vzdump(db_session, monkeypatch):
    import json as _json
    from vigilance.actions import runner
    from vigilance.database import crud
    from vigilance.database.models import ActionRun
    node = await crud.create_proxmox_node(db_session, name="pve-b", url="x", token_id="t", token_secret="s")
    inv = await crud.upsert_inventory(db_session, proxmox_node_id=node.id, vmid=101, name="entry-stack", type="lxc", status="running")
    await crud.set_setting(db_session, snapshots.BACKUP_KEY, "nfsDS716", "x")
    run = ActionRun(batch_id="b", inventory_id=inv.id, host_name=inv.name, kind="ssh_off", status="queued",
                    commands=_json.dumps(["true"]), skipped="[]", snapshot_requested=True)
    db_session.add(run)
    await db_session.commit()
    calls = []

    async def cannot(node, inv):
        return False, "Bind-Mount /x"

    async def fake_backup(node, inv, storage):
        calls.append(storage)
        return True, None

    async def no_snapshot(*a):
        raise AssertionError("no snapshot expected")

    class Res:
        stdout, stderr, exit_code = "ok", "", 0

    async def fake_run(target, body, timeout):
        return Res()

    async def target(db, i):
        return {}

    async def refresh(db, i):
        return True
    monkeypatch.setattr(snapshots, "can_snapshot", cannot)
    monkeypatch.setattr(snapshots, "backup", fake_backup)
    monkeypatch.setattr(snapshots, "create", no_snapshot)
    monkeypatch.setattr(runner, "_run", fake_run)
    monkeypatch.setattr(runner, "_ssh_target", target)
    monkeypatch.setattr(runner, "refresh_exposure", refresh)
    monkeypatch.setattr(runner, "blocked_reason", lambda inv, kind: None)

    from contextlib import asynccontextmanager
    from vigilance.database import base

    @asynccontextmanager
    async def same_session():
        yield db_session
    monkeypatch.setattr(base, "async_session_maker", same_session)
    assert await runner._execute_run(run.id)
    await db_session.refresh(run)
    assert calls == ["nfsDS716"] and run.status == "ok" and run.snapshot == "vzdump:nfsDS716"
