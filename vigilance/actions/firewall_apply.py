"""Turn a suggestion on the threat page into Proxmox firewall rules for a guest, with an automatic undo.

Only guests (LXC/VM), never the node or the datacenter. Steps:

1. ``plan``: read the guest's firewall live and build the rules to add: per chosen port one ACCEPT per
   source and then a DROP for everyone else (comment "Vigilance #<change>: ..."). Only these ports
   change. If the guest's firewall is off it is switched on with the input policy ACCEPT, so every other
   port stays reachable exactly as before.
2. ``apply``: store the state before, add the rules, switch the options, set ``firewall=1`` on the
   network card if missing. Then probe from the Proxmox node (whose address the plan knows) that the ports
   meant to stay reachable for it still answer; if one does not, undo at once.
3. The change waits for "Behalten". Without it the watchdog undoes it after the deadline (default 5 min).

Undo removes exactly the rules with this change's marker, restores the options and the network card.
Rules written by hand are never touched. Needs VM.Config.Network on the guest.
"""

import asyncio
import ipaddress
import json
import logging
import re
from datetime import datetime, timedelta
from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vigilance.config import settings
from vigilance.database.models import FirewallChange, Inventory, ProxmoxNode
from vigilance.discovery.proxmox import create_proxmox_client

logger = logging.getLogger(__name__)

MARK = "Vigilance #"
DEFAULT_MINUTES = 5
PROTOS = ("tcp", "udp")


class FirewallError(Exception):
    pass


class _Skip(Exception):
    pass


def _valid_source(src: str) -> str:
    src = (src or "").strip()
    if src in ("", "alle", "*"):
        return ""
    try:
        ipaddress.ip_network(src, strict=False)
    except ValueError:
        raise FirewallError(f"Quelle „{src}“ ist keine IP-Adresse oder kein Netz")
    return src


def _port(p) -> str:
    s = str(p).strip()
    if not re.fullmatch(r"\d{1,5}", s) or not 0 < int(s) <= 65535:
        raise FirewallError(f"Port „{p}“ ungültig")
    return s


def normalize_plan(body: dict) -> dict:
    """Validate the request: {inventory_id, allow: [{proto, port, sources: [..]}], enable_firewall,
    minutes}. Each allow entry becomes one ACCEPT rule per source ("" = from everywhere)."""
    allows = []
    for a in body.get("allow") or []:
        proto = str(a.get("proto", "tcp")).lower()
        if proto not in PROTOS:
            raise FirewallError(f"Protokoll „{proto}“ ungültig")
        port = _port(a.get("port"))
        sources = [_valid_source(s) for s in (a.get("sources") or [""])]
        if not sources:
            raise FirewallError(f"{proto}/{port}: keine Quelle gewählt")
        allows.append({"proto": proto, "port": port, "sources": sorted(set(sources)),
                       "note": str(a.get("note") or "")[:80]})
    if not allows:
        raise FirewallError("Keine Regel gewählt")
    minutes = int(body.get("minutes") or DEFAULT_MINUTES)
    return {"inventory_id": int(body["inventory_id"]), "allow": allows,
            "minutes": max(2, min(minutes, 30))}


async def _guest(db: AsyncSession, inventory_id: int):
    inv = await db.get(Inventory, inventory_id)
    if not inv or inv.type not in ("lxc", "qemu") or not inv.vmid:
        raise FirewallError("Nur Container und VMs; die Firewall des Proxmox-Hosts ändert Vigilance nicht")
    node = await db.get(ProxmoxNode, inv.proxmox_node_id)
    if not node:
        raise FirewallError("Proxmox-Node unbekannt")
    return inv, node


def _bridge(value: str) -> Optional[str]:
    m = re.search(r"(?:^|,)bridge=([^,]+)", str(value))
    return m.group(1) if m else None


def _net_with_firewall(value: str) -> str:
    parts = [p for p in str(value).split(",") if not p.startswith("firewall=")]
    return ",".join(parts + ["firewall=1"])


async def read_state(node: str, kind: str, vmid: int) -> dict:
    client = await create_proxmox_client(node)
    if client is None:
        raise FirewallError("Kein Zugang zur Proxmox-API")
    base = f"/api2/json/nodes/{node}/{kind}/{vmid}"
    async with client:
        opts = (await client._request("GET", base + "/firewall/options")).get("data") or {}
        rules = (await client._request("GET", base + "/firewall/rules")).get("data") or []
        config = (await client._request("GET", base + "/config")).get("data") or {}
    nets = {k: v for k, v in config.items() if re.fullmatch(r"net\d+", k)}
    return {"options": {k: opts.get(k) for k in ("enable", "policy_in") if opts.get(k) is not None},
            "rules": rules, "nets": nets}


def build_rules(plan: dict, change_id: int) -> List[dict]:
    out = []
    for a in plan["allow"]:
        for src in a["sources"]:
            r = {"type": "in", "action": "ACCEPT", "proto": a["proto"], "dport": a["port"], "enable": 1,
                 "comment": f"{MARK}{change_id}: {a['proto']}/{a['port']}" + (f" {a['note']}" if a["note"] else "")}
            if src:
                r["source"] = src
            out.append(r)
        if any(a["sources"]):  # restricted: everyone else is dropped for this port
            out.append({"type": "in", "action": "DROP", "proto": a["proto"], "dport": a["port"], "enable": 1,
                        "comment": f"{MARK}{change_id}: {a['proto']}/{a['port']} sonst gesperrt"})
    return out


async def preview(db: AsyncSession, body: dict) -> dict:
    plan = normalize_plan(body)
    inv, node = await _guest(db, plan["inventory_id"])
    kind = "lxc" if inv.type == "lxc" else "qemu"
    state = await read_state(node.name, kind, inv.vmid)
    enabled = bool(int(state["options"].get("enable") or 0))
    nic_missing = [k for k, v in state["nets"].items() if "firewall=1" not in str(v)]
    changes = [f"Regel: {r['action']} {r['proto']}" + (f"/{r['dport']}" if r.get("dport") else "")
               + f" von {r.get('source') or 'überall'}" for r in build_rules(plan, 0)]
    if not enabled:
        changes.append("Firewall des Gasts einschalten, Eingang standardmässig erlauben (ACCEPT): "
                       "alle anderen Ports bleiben wie bisher erreichbar")
    blocked = None
    if nic_missing:
        changes.append(f"Firewall an der Netzwerkkarte einschalten ({', '.join(nic_missing)}: firewall=1); "
                       "das Netz des Gasts kann dabei kurz unterbrochen werden")
        bridges = sorted({b for k in nic_missing if (b := _bridge(state["nets"][k]))})
        missing = [b for b in bridges if not await _may_use_bridge(node.name, b)]
        if missing:
            blocked = (f"Das Token darf die Netzwerkkarte nicht ändern: es fehlt SDN.Use auf "
                       f"{', '.join('/sdn/zones/localnetwork/' + b for b in missing)}. Entweder dieses Recht vergeben "
                       f"oder firewall=1 in Proxmox beim Gast unter Netzwerk selbst setzen und dann erneut versuchen.")
    return {"host": inv.name, "vmid": inv.vmid, "type": kind, "firewall_enabled": enabled,
            "policy_in": state["options"].get("policy_in") or "DROP", "nic_missing": nic_missing,
            "existing_rules": len(state["rules"]), "changes": changes, "plan": plan, "blocked": blocked,
            "probe_from": _node_ip(node.name)}


async def _may_use_bridge(node: str, bridge: str) -> bool:
    """Does the token have SDN.Use on the bridge (needed to change a container's network card)?"""
    client = await create_proxmox_client(node)
    if client is None:
        return False
    try:
        async with client:
            perms = (await client._request("GET", "/api2/json/access/permissions",
                                           params={"path": f"/sdn/zones/localnetwork/{bridge}"})).get("data") or {}
    except Exception:
        return True  # cannot tell: let the apply step report it
    return any("SDN.Use" in (privs or {}) for privs in perms.values())


def _node_cfg(name: str):
    return next((c for c in settings.proxmox_nodes if c.name == name), None)


def _node_ip(name: str) -> Optional[str]:
    cfg = _node_cfg(name)
    return cfg.ssh_host if cfg and cfg.ssh_host else None


def _covers(sources: List[str], ip: Optional[str]) -> bool:
    if not ip:
        return False
    for s in sources:
        if not s:
            return True
        try:
            if ipaddress.ip_address(ip) in ipaddress.ip_network(s, strict=False):
                return True
        except ValueError:
            continue
    return False


def _probe_sync(node_name: str, target: str, ports: List[str]) -> dict:
    from vigilance.discovery.ssh import DEFAULT_KEY_PATH, DEFAULT_KNOWN_HOSTS, get_ssh_pool
    cfg = _node_cfg(node_name)
    if not cfg or not cfg.ssh_host or not ports:
        return {}
    # same login as the scan uses for the node (vigilance-scan), not ssh_user
    client = get_ssh_pool().get_client(cfg.ssh_host, cfg.ssh_port or 22, cfg.host_user, cfg.ssh_key_path or DEFAULT_KEY_PATH,
                                       cfg.ssh_known_hosts or DEFAULT_KNOWN_HOSTS, 30)
    script = "; ".join(f"timeout 3 bash -c '</dev/tcp/{target}/{p}' 2>/dev/null && echo {p}=ok || echo {p}=fail"
                       for p in ports)
    res = client.run_command(script, timeout=30)
    if not res.stdout and res.stderr:
        raise RuntimeError(res.stderr)
    out = {}
    for line in (res.stdout or "").splitlines():
        if "=" in line:
            k, v = line.strip().split("=", 1)
            out[k] = v
    return out


async def probe(node_name: str, target: Optional[str], ports: List[str]) -> dict:
    if not target or not ports:
        return {}
    try:
        return await asyncio.to_thread(_probe_sync, node_name, target, ports)
    except Exception as exc:
        logger.warning("Firewall probe failed: %s", exc)
        return {}


async def apply(db: AsyncSession, body: dict, user: Optional[str]) -> FirewallChange:
    plan = normalize_plan(body)
    inv, node = await _guest(db, plan["inventory_id"])
    if (await db.execute(select(FirewallChange).where(FirewallChange.inventory_id == inv.id,
                                                      FirewallChange.status == "pending"))).first():
        raise FirewallError("Für diesen Host wartet schon eine Änderung auf Bestätigung")
    kind = "lxc" if inv.type == "lxc" else "qemu"
    before = await read_state(node.name, kind, inv.vmid)
    for key, value in before["nets"].items():  # refuse before touching anything
        if "firewall=1" not in str(value) and (b := _bridge(value)) and not await _may_use_bridge(node.name, b):
            raise FirewallError(f"Das Token darf die Netzwerkkarte {key} nicht ändern (SDN.Use auf "
                                f"/sdn/zones/localnetwork/{b} fehlt). firewall=1 in Proxmox selbst setzen "
                                f"oder das Recht vergeben; es wurde nichts geändert.")
    change = FirewallChange(inventory_id=inv.id, host_name=inv.name, node=node.name, guest_type=kind, vmid=inv.vmid,
                            status="pending", plan=json.dumps(plan), before=json.dumps(before), created_by=user,
                            deadline_at=datetime.utcnow() + timedelta(minutes=plan["minutes"]))
    db.add(change)
    await db.flush()

    # TCP ports meant to stay reachable for the node: probe them before and after
    node_ip = _node_ip(node.name)
    check_ports = sorted({a["port"] for a in plan["allow"] if a["proto"] == "tcp" and _covers(a["sources"], node_ip)})
    before_probe = await probe(node.name, inv.ip_address, check_ports)

    client = await create_proxmox_client(node.name)
    if client is None:
        raise FirewallError("Kein Zugang zur Proxmox-API")
    base = f"/api2/json/nodes/{node.name}/{kind}/{inv.vmid}"
    try:
        async with client:
            # Proxmox inserts a new rule at the top; go backwards so the list keeps its order
            for rule in reversed(build_rules(plan, change.id)):
                await client._request("POST", base + "/firewall/rules", data=rule)
            await db.flush()
            if not int(before["options"].get("enable") or 0):
                await client._request("PUT", base + "/firewall/options", data={"enable": 1, "policy_in": "ACCEPT"})
            for key, value in before["nets"].items():
                if "firewall=1" not in str(value):
                    try:
                        await client._request("PUT", base + "/config", data={key: _net_with_firewall(value)})
                    except Exception as exc:
                        if "403" in str(exc):
                            raise FirewallError(
                                f"Proxmox verweigert das Ändern der Netzwerkkarte {key} (firewall=1): das Token braucht "
                                f"zusätzlich SDN.Use auf /sdn/zones/localnetwork/{_bridge(value) or '<bridge>'}. "
                                f"Alternativ firewall=1 in Proxmox beim Gast unter Netzwerk selbst setzen.")
                        raise
    except Exception as exc:
        detail = str(exc) if isinstance(exc, FirewallError) else f"Fehler beim Setzen: {exc}"
        await revert(db, change, reason=detail[:600] + " Alles zurückgenommen.", force=True)
        raise FirewallError(change.message)

    try:  # state right after the change: revert compares against it to spot later edits by hand
        after = await read_state(node.name, kind, inv.vmid)
        data = json.loads(change.before or "{}")
        data["after"] = {"options": after["options"], "nets": after["nets"]}
        change.before = json.dumps(data)
        await db.flush()
    except Exception as exc:
        logger.warning("Could not read firewall state after change %s: %s", change.id, exc)
    await asyncio.sleep(3)  # pve-firewall picks up changes within a few seconds
    after_probe = await probe(node.name, inv.ip_address, check_ports)
    lost = [p for p in check_ports if before_probe.get(p) == "ok" and after_probe.get(p) != "ok"]
    if lost:
        await revert(db, change, reason=f"Port {', '.join(lost)} danach nicht mehr erreichbar, sofort zurückgenommen", force=True)
        return change
    if not check_ports:
        change.message = "Keine Prüfung möglich (kein Port für den Proxmox-Host freigegeben)"
    else:
        parts = []
        for p in check_ports:
            if before_probe.get(p) == "ok" and after_probe.get(p) == "ok":
                parts.append(f"tcp/{p} erreichbar")
            elif before_probe.get(p) != "ok" and p in before_probe:
                parts.append(f"tcp/{p} war schon vorher nicht erreichbar")
            elif inv.status != "running":
                parts.append(f"tcp/{p} nicht geprüft (Gast läuft nicht)")
            else:
                parts.append(f"tcp/{p} nicht geprüft (Prüfung fehlgeschlagen)")
        change.message = "Vom Proxmox-Host: " + ", ".join(parts)
    await db.flush()
    return change


class FirewallConflict(FirewallError):
    """The guest's firewall options or network card changed after Vigilance's change."""

    def __init__(self, details: List[str]):
        super().__init__("Seit der Änderung wurde von Hand geändert: " + "; ".join(details))
        self.details = details


def conflicts(before: dict, current: dict) -> List[str]:
    """Differences between the state right after Vigilance's change and now (options, network cards)."""
    after = before.get("after")
    if not after:
        return []
    out = []
    for key in sorted(set(after.get("options", {})) | set(current.get("options", {}))):
        a, c = after.get("options", {}).get(key), current.get("options", {}).get(key)
        if str(a) != str(c):
            out.append(f"Option {key}: damals {a if a is not None else '–'}, jetzt {c if c is not None else '–'}")
    for key in sorted(set(after.get("nets", {})) | set(current.get("nets", {}))):
        if after.get("nets", {}).get(key) != current.get("nets", {}).get(key):
            out.append(f"Netzwerkkarte {key} geändert")
    return out


async def revert(db: AsyncSession, change: FirewallChange, reason: str, force: bool = False) -> FirewallChange:
    """Undo: remove the change's rules; restore options and network cards unless they were changed by
    hand since (then FirewallConflict, unless force: only the rules are removed and the rest is kept)."""
    before = json.loads(change.before or "{}")
    base = f"/api2/json/nodes/{change.node}/{change.guest_type}/{change.vmid}"
    errors = []
    kept = []
    current = await read_state(change.node, change.guest_type, change.vmid)
    diff = conflicts(before, current)
    if diff and not force:
        raise FirewallConflict(diff)
    client = await create_proxmox_client(change.node)
    if client is None:
        raise FirewallError("Kein Zugang zur Proxmox-API")
    async with client:
        try:  # delete our rules, highest position first so positions stay valid
            rules = (await client._request("GET", base + "/firewall/rules")).get("data") or []
            ours = sorted((r for r in rules if str(r.get("comment", "")).startswith(f"{MARK}{change.id}:")),
                          key=lambda r: -int(r.get("pos", 0)))
            for r in ours:
                await client._request("DELETE", base + f"/firewall/rules/{r['pos']}")
        except Exception as exc:
            errors.append(f"Regeln: {exc}")
        if diff:  # forced: keep the options and network cards as they are now, remove only our rules
            kept.append("Optionen und Netzwerkkarte belassen (" + "; ".join(diff) + ")")
        try:
            if diff:
                raise _Skip()
            opts = before.get("options") or {}
            data = {"enable": int(opts.get("enable") or 0)}
            if opts.get("policy_in"):
                data["policy_in"] = opts["policy_in"]
            else:
                data["delete"] = "policy_in"
            await client._request("PUT", base + "/firewall/options", data=data)
        except _Skip:
            pass
        except Exception as exc:
            errors.append(f"Optionen: {exc}")
        try:
            if diff:
                raise _Skip()
            current = (await client._request("GET", base + "/config")).get("data") or {}
            for key, value in (before.get("nets") or {}).items():
                if current.get(key) != value:
                    await client._request("PUT", base + "/config", data={key: value})
        except _Skip:
            pass
        except Exception as exc:
            errors.append(f"Netzwerkkarte: {exc}")
    change.status = "failed" if errors else "reverted"
    note = ". ".join([reason] + kept)
    change.message = (note + (". Fehler beim Zurücknehmen: " + "; ".join(errors) if errors else ""))[:1000]
    change.finished_at = datetime.utcnow()
    await db.flush()
    return change


async def confirm(db: AsyncSession, change: FirewallChange) -> FirewallChange:
    if change.status != "pending":
        raise FirewallError("Diese Änderung wartet nicht auf Bestätigung")
    change.status = "confirmed"
    change.finished_at = datetime.utcnow()
    await db.flush()
    return change


async def watchdog(db: AsyncSession) -> int:
    """Undo pending changes past their deadline. Returns how many."""
    due = (await db.execute(select(FirewallChange).where(FirewallChange.status == "pending",
                                                         FirewallChange.deadline_at < datetime.utcnow()))).scalars().all()
    for change in due:
        try:
            await revert(db, change, reason="Nicht bestätigt, automatisch zurückgenommen", force=True)
        except Exception as exc:
            logger.error("Firewall watchdog could not revert change %s: %s", change.id, exc)
    return len(due)


def as_dict(c: FirewallChange) -> dict:
    before = json.loads(c.before or "{}")
    return {"rules_before": len(before.get("rules") or []),
            "options_before": before.get("options"), "nets_changed": [k for k, v in (before.get("nets") or {}).items() if "firewall=1" not in str(v)],
            "node": c.node, "guest_type": c.guest_type,
            "id": c.id, "inventory_id": c.inventory_id, "host_name": c.host_name, "vmid": c.vmid, "status": c.status,
            "plan": json.loads(c.plan), "message": c.message, "created_by": c.created_by,
            "created_at": c.created_at.isoformat() + "Z" if c.created_at else None,
            "deadline_at": c.deadline_at.isoformat() + "Z" if c.deadline_at else None,
            "finished_at": c.finished_at.isoformat() + "Z" if c.finished_at else None}
