"""Activating firewall rules for a guest: rules, options, network card, undo, watchdog."""
import json
from datetime import datetime, timedelta

import pytest
import pytest_asyncio

from vigilance.actions import firewall_apply as fa
from vigilance.database import crud


class FakePve:
    """Minimal in-memory Proxmox firewall API for one guest."""

    def __init__(self, enable=0, policy=None, net="name=eth0,bridge=vmbr0,ip=dhcp", rules=None):
        self.options = {"enable": enable, **({"policy_in": policy} if policy else {})}
        self.rules = list(rules or [])
        self.config = {"hostname": "vw", "net0": net}
        self.calls = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    def _numbered(self):
        return [{**r, "pos": i} for i, r in enumerate(self.rules)]

    async def _request(self, method, path, data=None, **kw):
        self.calls.append((method, path, dict(data or {})))
        if path.endswith("/firewall/options"):
            if method == "GET":
                return {"data": dict(self.options)}
            for k in str((data or {}).get("delete", "")).split(","):
                self.options.pop(k, None) if k else None
            self.options.update({k: v for k, v in (data or {}).items() if k != "delete"})
            return {"data": None}
        if path.endswith("/firewall/rules"):
            if method == "GET":
                return {"data": self._numbered()}
            self.rules.insert(0, dict(data))
            return {"data": None}
        if "/firewall/rules/" in path and method == "DELETE":
            self.rules.pop(int(path.rsplit("/", 1)[1]))
            return {"data": None}
        if path.endswith("/config"):
            if method == "GET":
                return {"data": dict(self.config)}
            self.config.update(data)
            return {"data": None}
        raise AssertionError(path)


@pytest_asyncio.fixture
async def guest(db_session, monkeypatch):
    node = await crud.create_proxmox_node(db_session, name="pve", url="x", token_id="t", token_secret="s")
    inv = await crud.upsert_inventory(db_session, proxmox_node_id=node.id, vmid=118, name="vaultwarden", type="lxc",
                                      status="running")
    inv.ip_address = "192.168.192.118"
    await db_session.commit()
    pve = FakePve(rules=[{"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "22", "comment": "von Hand", "enable": 1}])

    async def client(name):
        return pve
    monkeypatch.setattr(fa, "create_proxmox_client", client)
    monkeypatch.setattr(fa, "_node_ip", lambda name: "192.168.192.49")
    monkeypatch.setattr(fa.asyncio, "sleep", _nosleep)

    async def may_use(node, bridge):
        return True
    monkeypatch.setattr(fa, "_may_use_bridge", may_use)
    return db_session, inv, pve


async def _nosleep(*a):
    return None


BODY = {"inventory_id": 0, "allow": [{"proto": "tcp", "port": "8000", "sources": ["192.168.192.101"], "note": "nur Zoraxy"}]}


def test_plan_validation():
    with pytest.raises(fa.FirewallError):
        fa.normalize_plan({"inventory_id": 1, "allow": [{"proto": "tcp", "port": "99999"}]})
    with pytest.raises(fa.FirewallError):
        fa.normalize_plan({"inventory_id": 1, "allow": [{"proto": "tcp", "port": "80", "sources": ["evil;rm"]}]})
    plan = fa.normalize_plan({"inventory_id": 1, "allow": [{"proto": "tcp", "port": "80", "sources": ["10.0.0.0/8", ""]}]})
    rules = fa.build_rules(plan, 7)
    assert [r.get("source") for r in rules] == [None, "10.0.0.0/8", None]
    assert rules[-1]["action"] == "DROP" and all(r["comment"].startswith("Vigilance #7:") for r in rules)
    open_plan = fa.normalize_plan({"inventory_id": 1, "allow": [{"proto": "udp", "port": "51822"}]})
    assert [r["action"] for r in fa.build_rules(open_plan, 1)] == ["ACCEPT"]  # from everywhere: no DROP


@pytest.mark.asyncio
async def test_apply_confirm_and_revert(guest, monkeypatch):
    db, inv, pve = guest
    probes = iter([{"8000": "ok"}, {"8000": "ok"}])

    async def probe(node, target, ports):
        return next(probes) if ports else {}
    monkeypatch.setattr(fa, "probe", probe)
    preview = await fa.preview(db, {**BODY, "inventory_id": inv.id})
    assert not preview["firewall_enabled"] and preview["nic_missing"] == ["net0"]
    # Zoraxy only: the node is not allowed, so nothing to probe
    change = await fa.apply(db, {**BODY, "inventory_id": inv.id}, "patrick")
    assert change.status == "pending" and "Keine Prüfung" in change.message
    assert [r["action"] for r in pve.rules] == ["ACCEPT", "DROP", "ACCEPT"]
    assert pve.rules[0]["source"] == "192.168.192.101" and pve.rules[2]["comment"] == "von Hand"
    assert pve.options == {"enable": 1, "policy_in": "ACCEPT"} and "firewall=1" in pve.config["net0"]
    await fa.revert(db, change, "test")
    assert change.status == "reverted"
    assert pve.rules == [{"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "22", "comment": "von Hand", "enable": 1}]
    assert pve.options == {"enable": 0} and pve.config["net0"] == "name=eth0,bridge=vmbr0,ip=dhcp"


@pytest.mark.asyncio
async def test_lost_port_reverts_at_once(guest, monkeypatch):
    db, inv, pve = guest
    probes = iter([{"8000": "ok"}, {"8000": "fail"}])

    async def probe(node, target, ports):
        assert ports == ["8000"]
        return next(probes)
    monkeypatch.setattr(fa, "probe", probe)
    change = await fa.apply(db, {"inventory_id": inv.id, "allow": [{"proto": "tcp", "port": "8000",
                                                                    "sources": ["192.168.192.0/24"]}]}, None)
    assert change.status == "reverted" and "8000" in change.message and len(pve.rules) == 1


@pytest.mark.asyncio
async def test_watchdog_and_single_pending(guest, monkeypatch):
    db, inv, pve = guest

    async def probe(node, target, ports):
        return {}
    monkeypatch.setattr(fa, "probe", probe)
    change = await fa.apply(db, {**BODY, "inventory_id": inv.id}, None)
    with pytest.raises(fa.FirewallError):
        await fa.apply(db, {**BODY, "inventory_id": inv.id}, None)
    assert await fa.watchdog(db) == 0
    change.deadline_at = datetime.utcnow() - timedelta(seconds=1)
    await db.flush()
    assert await fa.watchdog(db) == 1 and change.status == "reverted" and len(pve.rules) == 1


@pytest.mark.asyncio
async def test_node_is_refused(db_session):
    node = await crud.create_proxmox_node(db_session, name="pve", url="x", token_id="t", token_secret="s")
    inv = await crud.upsert_inventory(db_session, proxmox_node_id=node.id, vmid=0, name="pve", type="node", status="running")
    with pytest.raises(fa.FirewallError):
        await fa.preview(db_session, {**BODY, "inventory_id": inv.id})


@pytest.mark.asyncio
async def test_failed_probe_is_not_reported_as_reachable(guest, monkeypatch):
    db, inv, pve = guest

    async def probe(node, target, ports):
        return {}  # e.g. login to the node failed
    monkeypatch.setattr(fa, "probe", probe)
    change = await fa.apply(db, {"inventory_id": inv.id, "allow": [{"proto": "tcp", "port": "22",
                                                                    "sources": ["192.168.192.0/24"]}]}, None)
    assert change.status == "pending" and "nicht geprüft" in change.message and "erreichbar" not in change.message


@pytest.mark.asyncio
async def test_revert_after_manual_edit_asks_then_keeps_options(guest, monkeypatch):
    db, inv, pve = guest

    async def probe(node, target, ports):
        return {}
    monkeypatch.setattr(fa, "probe", probe)
    change = await fa.apply(db, {**BODY, "inventory_id": inv.id}, None)
    await fa.confirm(db, change)
    pve.options["policy_in"] = "DROP"  # edited by hand in Proxmox afterwards
    with pytest.raises(fa.FirewallConflict) as exc:
        await fa.revert(db, change, "test")
    assert "policy_in" in exc.value.details[0] and change.status == "confirmed"
    assert len(pve.rules) == 3  # nothing touched yet
    await fa.revert(db, change, "test", force=True)
    assert change.status == "reverted" and "belassen" in change.message
    assert len(pve.rules) == 1 and pve.options["policy_in"] == "DROP" and "firewall=1" in pve.config["net0"]


@pytest.mark.asyncio
async def test_change_details(guest, monkeypatch):
    db, inv, pve = guest

    async def probe(node, target, ports):
        return {}
    monkeypatch.setattr(fa, "probe", probe)
    d = fa.as_dict(await fa.apply(db, {**BODY, "inventory_id": inv.id}, "patrick"))
    assert d["rules_before"] == 1 and d["options_before"] == {"enable": 0} and d["nets_changed"] == ["net0"]
    assert d["created_by"] == "patrick" and d["plan"]["allow"][0]["port"] == "8000"


@pytest.mark.asyncio
async def test_missing_bridge_permission_changes_nothing(guest, monkeypatch):
    db, inv, pve = guest

    async def may_use(node, bridge):
        return False
    monkeypatch.setattr(fa, "_may_use_bridge", may_use)
    p = await fa.preview(db, {**BODY, "inventory_id": inv.id})
    assert "SDN.Use" in p["blocked"] and "vmbr0" in p["blocked"]
    with pytest.raises(fa.FirewallError) as exc:
        await fa.apply(db, {**BODY, "inventory_id": inv.id}, None)
    assert "nichts geändert" in str(exc.value)
    assert len(pve.rules) == 1 and pve.options == {"enable": 0}  # untouched


@pytest.mark.asyncio
async def test_error_text_is_kept(guest, monkeypatch):
    db, inv, pve = guest
    orig = pve._request

    async def failing(method, path, data=None, **kw):
        if method == "PUT" and path.endswith("/config"):
            raise RuntimeError("403, message='Permission check failed'")
        return await orig(method, path, data, **kw)
    pve._request = failing

    async def probe(node, target, ports):
        return {}
    monkeypatch.setattr(fa, "probe", probe)
    with pytest.raises(fa.FirewallError) as exc:
        await fa.apply(db, {**BODY, "inventory_id": inv.id}, None)
    assert "SDN.Use" in str(exc.value) and "zurückgenommen" in str(exc.value)
    assert len(pve.rules) == 1 and pve.options == {"enable": 0}
