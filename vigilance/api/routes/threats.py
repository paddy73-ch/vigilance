"""Threat page: which open vulnerabilities are a real threat?

Ranks open findings by evidence of attacks (CISA KEV), predicted exploitation (FIRST EPSS),
severity and whether the vulnerable package is in use (running / listening on a port, from the
scan's exposure check). Workarounds are only shown where an advisory has a section for them.
"""

import json
from collections import defaultdict
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vigilance.api.deps import get_current_user_optional, get_db, require_write_access
from vigilance.core.security import User
from vigilance.cve import internet
from vigilance.cve.advisories import SEVERITY_RANK, cves_of, vuln_key
from vigilance.cve.threat import LEVELS, debian_unimportant, extract_workaround, load_intel, threat_level
from vigilance.database import crud
from vigilance.database.models import CVEEntry, DiscoveredTool, FirewallChange, Inventory, VulnerabilityFinding
from vigilance.discovery.exposure import package_exposure
from vigilance.discovery.firewall import evaluate
from vigilance.discovery.guestfw import evaluate_guest

router = APIRouter()

F, T, C, I = VulnerabilityFinding, DiscoveredTool, CVEEntry, Inventory
EXPOSURE_ORDER = {"internet": -1, "network": 0, "local": 1, "running": 2, "unknown": 3, "idle": 4}
LEVEL_ORDER = {lvl: i for i, lvl in enumerate(LEVELS)}
SOURCE_LABEL = {"ghsa": "GitHub Advisory", "osv": "OSV", "nvd": "NVD", "debian": "Debian", "ubuntu": "Ubuntu",
                "tailscale": "Tailscale", "proxmox": "Proxmox"}


def _check_of(check_json: Optional[str]) -> dict:
    try:
        return (json.loads(check_json) or {}) if check_json else {}
    except (TypeError, ValueError):
        return {}


def _router_state(raw: Optional[str]) -> Optional[dict]:
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


def address_scope(local: str) -> dict:
    """Where a socket listens: 0.0.0.0:22 -> all IPv4 addresses, [::]:22 -> all (IPv6, usually IPv4 too)."""
    addr, _, _port = local.rpartition(":")
    iface = None
    if "%" in addr:
        addr, iface = addr.split("%", 1)
    addr = addr.strip("[]")
    if addr in ("0.0.0.0",):
        text, kind = "alle IPv4-Adressen", "any"
    elif addr in ("::", "*", ""):
        text, kind = "alle Adressen" + (" (IPv6, meist auch IPv4)" if addr == "::" else ""), "any"
    elif addr.startswith("127.") or addr == "::1" or addr.startswith("::ffff:127."):
        text, kind = "nur lokal (" + addr + ")", "loopback"
    else:
        text, kind = "nur " + addr, "ip"
    if iface:
        text += f" über {iface}"
    return {"address": addr or "*", "text": text, "kind": kind}


def _iso(d) -> Optional[str]:
    return d.isoformat() if d else None


STATE_RANK = {"blocked": 0, "restricted": 1, "open": 2, "none": 3, "unknown": 4}


SSH_PROCESSES = ("sshd", "sshd-session", "systemd")  # systemd: ssh.socket activation


def combine(pve_fw: dict, guest_fw: dict) -> dict:
    """Effective result of the Proxmox firewall (in front of the host) and the one inside it: a connection
    must pass both, so the stricter one counts. 'unknown' only if neither restricts the port."""
    layers = [("Proxmox", pve_fw), ("im Host", guest_fw)]
    restricting = [(n, f) for n, f in layers if f and f["state"] in ("blocked", "restricted")]
    if restricting:
        name, best = min(restricting, key=lambda x: STATE_RANK[x[1]["state"]])
        allowed = best["allowed"] if best["state"] == "restricted" else []
        return {"state": best["state"], "allowed": allowed, "by": [n for n, _ in restricting],
                "notes": [x for _, f in layers if f for x in f["notes"]]}
    states = [f["state"] for _, f in layers if f]
    state = "open" if "open" in states else ("unknown" if "unknown" in states else "none")
    return {"state": state, "allowed": [], "by": [], "notes": [x for _, f in layers if f for x in f["notes"]]}


@router.get("/threats")
async def threats(include_low: bool = Query(False), db: AsyncSession = Depends(get_db),
                  _: Optional[User] = Depends(get_current_user_optional)):
    rows = (await db.execute(
        select(F.fix_available, F.fixed_version, F.urgency, T.inventory_id, T.tool_name, T.source_type,
               func.coalesce(T.source_name, T.tool_name).label("pkg"),
               func.coalesce(T.source_version, T.detected_version).label("version"),
               C.id.label("entry_id"), C.cve_id, C.upstream_ids, C.title, C.severity, C.cvss_score)
        .select_from(F).join(T, T.id == F.discovered_tool_id).join(C, C.id == F.cve_entry_id)
        .where(F.status == "open", T.removed_at.is_(None))
    )).all()

    hosts = {i.id: i for i in (await db.execute(
        select(I).where(I.id.in_({r.inventory_id for r in rows} or {0})))).scalars()}
    checks = {hid: _check_of(h.removal_check) for hid, h in hosts.items()}
    exposure = {hid: c.get("exposure") for hid, c in checks.items()}

    # internet: router forwards (setting) + Zoraxy routes (from the host that runs Zoraxy)
    every = (await db.execute(select(I.id, I.name, I.ip_address, I.removal_check))).all()
    zhost, zdata = None, None
    for row in every:
        z = (_check_of(row.removal_check).get("exposure") or {}).get("zoraxy")
        if z:
            zhost, zdata = {"id": row.id, "name": row.name, "ip": row.ip_address}, z
            break
    net = internet.build([{"id": r.id, "name": r.name, "ip": r.ip_address} for r in every],
                         internet.load_forwards(await crud.get_setting(db, internet.FORWARDS_KEY)), zhost, zdata)

    groups: Dict[str, dict] = {}
    for r in rows:
        key = vuln_key(r.cve_id, r.upstream_ids) or r.cve_id
        g = groups.get(key)
        if g is None:
            g = groups[key] = {"key": key, "cves": set(), "entries": set(), "entry_id": r.entry_id,
                               "title": r.title, "severity": "NONE", "cvss": None, "urgencies": set(),
                               "occ": {}}
        g["cves"].update(cves_of(r.cve_id, r.upstream_ids) or ([key] if key.startswith("CVE-") else []))
        g["entries"].add(r.entry_id)
        sev = (r.severity or "NONE").upper()
        if SEVERITY_RANK.get(sev, 0) > SEVERITY_RANK.get(g["severity"], 0):
            g["severity"], g["entry_id"], g["title"] = sev, r.entry_id, r.title or g["title"]
        if r.cvss_score and (g["cvss"] or 0) < r.cvss_score:
            g["cvss"] = r.cvss_score
        g["title"] = g["title"] or r.title
        g["urgencies"].add(r.urgency or "")
        exp = "unknown" if r.source_type != "ssh_pkg" else package_exposure(exposure.get(r.inventory_id), r.tool_name)
        okey = (r.inventory_id, r.pkg)
        o = g["occ"].get(okey)
        if o is None:
            h = hosts.get(r.inventory_id)
            o = g["occ"][okey] = {"host": {"id": r.inventory_id, "name": h.name if h else "?",
                                           "type": h.type if h else None, "vmid": h.vmid if h else None},
                                  "package": r.pkg, "version": r.version, "binaries": set(), "exposure": exp,
                                  "fix": False, "fixed_version": None, "ports": [], "sockets": [],
                                  "host_ip": h.ip_address if h else None}
        o["binaries"].add(r.tool_name)
        if EXPOSURE_ORDER[exp] < EXPOSURE_ORDER[o["exposure"]]:
            o["exposure"] = exp
        if r.fix_available:
            o["fix"], o["fixed_version"] = True, r.fixed_version or o["fixed_version"]
        if exp in ("network", "local"):
            socks = ((exposure.get(r.inventory_id) or {}).get("listening") or {}).get(r.tool_name) or []
            fw = checks.get(r.inventory_id, {}).get("firewall")
            for s in socks:
                label = f"{s.get('proto')}/{s.get('port')} {s.get('process') or ''}".strip()
                if label not in o["ports"]:
                    o["ports"].append(label)
                proto = "udp" if str(s.get("proto", "")).startswith("udp") else "tcp"
                key = (proto, s.get("local"))
                hit = next((x for x in o["sockets"] if (x["proto"], x["local"]) == key), None)
                if hit:
                    if s.get("process") and s["process"] not in hit["processes"]:
                        hit["processes"].append(s["process"])
                    continue
                scope = address_scope(s.get("local") or "")
                gfw = (exposure.get(r.inventory_id) or {}).get("guestfw")
                port_s = str(s.get("port"))
                docker_port = s.get("process") == "docker-proxy" or f"{proto}/{port_s}" in ((gfw or {}).get("docker_published") or [])
                local_only = scope["kind"] == "loopback"
                pve_fw = None if local_only else evaluate(fw, proto, port_s)
                guest_fw = None if local_only else evaluate_guest(gfw, proto, port_s, docker_port)
                inet = [] if local_only else [
                    {"via": e["via"], "label": e["label"], "internet": e["internet"], "access": e["access"]["text"],
                     "access_kind": e["access"]["kind"], "auth": e["auth"]}
                    for e in net["by_port"].get((r.inventory_id, proto, int(port_s) if port_s.isdigit() else -1), [])]
                o["sockets"].append({
                    "internet": inet,
                    "proto": proto, "port": s.get("port"), "local": s.get("local"), "scope": scope,
                    "processes": [s["process"]] if s.get("process") else [], "docker": docker_port,
                    "firewall": None if local_only else combine(pve_fw, guest_fw),
                    "pve_firewall": pve_fw, "guest_firewall": guest_fw,
                })

    kev, epss = await load_intel(db, {c for g in groups.values() for c in g["cves"]})

    items, counts = [], {lvl: 0 for lvl in LEVELS}
    for g in groups.values():
        k = next((kev[c] for c in sorted(g["cves"]) if c in kev), None)
        e = max((epss[c] for c in g["cves"] if c in epss), key=lambda s: s.score, default=None)
        for o in g["occ"].values():
            if o["exposure"] == "network" and any(e["internet"] for x in o["sockets"] for e in x.get("internet") or []):
                o["exposure"] = "internet"
            # every network socket blocked by the Proxmox firewall: reachable only from the host itself
            nets = [x for x in o["sockets"] if x["scope"]["kind"] != "loopback"]
            if o["exposure"] in ("network", "internet") and nets and all((x["firewall"] or {}).get("state") == "blocked" for x in nets):
                o["exposure"], o["shielded"] = "running", True
        occ = sorted(g["occ"].values(), key=lambda o: (EXPOSURE_ORDER[o["exposure"]], o["host"]["name"]))
        best = occ[0]["exposure"] if occ else "unknown"
        level, reasons = threat_level(kev=k is not None, epss=e.score if e else None,
                                      severity=g["severity"], exposure=best)
        if g["urgencies"] == {"unimportant"}:
            level = debian_unimportant(level, k is not None)
            reasons.append("Debian stuft die Lücke als unwichtig ein")
        counts[level] += 1
        if level == "low" and not include_low:
            continue
        for o in occ:
            o["binaries"] = sorted(o["binaries"])
        items.append({
            "key": g["key"], "cves": sorted(g["cves"]), "entry_id": g["entry_id"], "title": g["title"],
            "severity": g["severity"], "cvss": g["cvss"], "level": level, "reasons": reasons,
            "exposure": best,
            "kev": {"date_added": _iso(k.date_added), "due_date": _iso(k.due_date), "ransomware": k.ransomware,
                    "name": k.name, "required_action": k.required_action} if k else None,
            "epss": {"score": e.score, "percentile": e.percentile, "date": _iso(e.score_date), "cve": e.cve_id} if e else None,
            "fix": any(o["fix"] for o in occ), "occurrences": occ, "_entries": g["entries"],
        })

    # Workarounds: only from advisories that have such a section (GitHub advisories, Markdown)
    entry_ids = {i for it in items for i in it["_entries"]}
    texts: Dict[int, tuple] = {}
    if entry_ids:
        for cid, src, desc in (await db.execute(
                select(C.id, C.source, C.description).where(
                    C.id.in_(entry_ids),
                    or_(C.description.ilike("%workaround%"), C.description.ilike("%mitigation%"))))).all():
            texts[cid] = (src, desc)
    for it in items:
        it["workaround"] = None
        for cid in sorted(it.pop("_entries")):
            if cid in texts:
                text = extract_workaround(texts[cid][1])
                if text:
                    it["workaround"] = {"text": text, "source": SOURCE_LABEL.get(texts[cid][0], texts[cid][0])}
                    break

    items.sort(key=lambda it: (LEVEL_ORDER[it["level"]], it["kev"] is None, -(it["epss"] or {}).get("score", 0),
                               -SEVERITY_RANK.get(it["severity"], 0), EXPOSURE_ORDER[it["exposure"]], it["key"]))

    status = {s.source: s for s in await crud.get_all_sync_status(db)}

    def src(name):
        s = status.get(name)
        return {"status": s.status if s else None, "entries": s.entries_count if s else 0,
                "last_success_at": s.last_success_at.isoformat() + "Z" if s and s.last_success_at else None,
                "note": s.error_message if s else None}

    # sources already used in guest firewall rules: offered when restricting a port
    known_sources = set()
    for row in every:
        fwc = _check_of(row.removal_check).get("firewall") or {}
        for rule in fwc.get("rules") or []:
            rule_src = rule.get("source")
            if rule_src and not str(rule_src).startswith("+") and "," not in str(rule_src):
                known_sources.add(str(rule_src))
    entries = [{k: v for k, v in e.items()} for e in net["entries"]]
    entries.sort(key=lambda e: (not e["internet"], e["via"], e["label"]))
    checked = [h for h in hosts.values() if exposure.get(h.id)]
    return {
        "counts": counts, "items": items,
        "router": _router_state(await crud.get_setting(db, "router.state")),
        "fw_sources": sorted(known_sources), "zoraxy_ip": zhost["ip"] if zhost else None,
        "internet": {"entries": entries, "zoraxy_host": net["zoraxy_host"], "zoraxy_public": net["zoraxy_public"],
                     "forwards": len(internet.load_forwards(await crud.get_setting(db, internet.FORWARDS_KEY)))},
        "sources": {"kev": src("kev"), "epss": src("epss")},
        "exposure": {
            "hosts": len(hosts),
            "checked": sum(1 for h in checked if exposure[h.id].get("supported") and exposure[h.id].get("root")),
            "partial": sorted(h.name for h in checked if exposure[h.id].get("supported") and not exposure[h.id].get("root")),
        },
    }


# ---------------------------------------------------------------- restriction suggestions

PORT_ALLOW_KEY = "port_allow"  # app_settings: JSON {"<inventory id>/<proto>/<port>": "why it stays open"}


def load_port_allow(raw: Optional[str]) -> dict:
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        return {}
    return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}


class PortAllowBody(BaseModel):
    inventory_id: int
    proto: str = Field(pattern="^(tcp|udp)$")
    port: str = Field(pattern=r"^\d{1,5}$")
    note: Optional[str] = Field(None, max_length=300)  # None: take the permission back


@router.put("/threats/port-allow")
async def set_port_allow(body: PortAllowBody, db: AsyncSession = Depends(get_db),
                         _: User = Depends(require_write_access)):
    """"Zulassen": the port stays open on purpose, with a note why. It is no longer proposed for restriction."""
    note = (body.note or "").strip() if body.note is not None else None
    if body.note is not None and not note:
        raise HTTPException(status_code=400, detail="Bitte eine Begründung angeben, warum der Port offen sein soll")
    if not await db.get(I, body.inventory_id):
        raise HTTPException(status_code=404, detail="Host nicht gefunden")
    allow = load_port_allow(await crud.get_setting(db, PORT_ALLOW_KEY))
    key = f"{body.inventory_id}/{body.proto}/{int(body.port)}"
    if note is None:
        allow.pop(key, None)
    else:
        allow[key] = note
    await crud.set_setting(db, PORT_ALLOW_KEY, json.dumps(allow, ensure_ascii=False), "Ports allowed to stay open (UI)")
    await db.commit()
    return {"allowed": note is not None, "note": note}


SKIP_PROCESSES = {"dhclient", "dhclient3", "systemd-network", "chronyd"}  # clients / time sync answers


def _lan_of(ip: Optional[str]) -> Optional[str]:
    try:
        import ipaddress
        return str(ipaddress.ip_network(f"{ip}/24", strict=False)) if ip else None
    except ValueError:
        return None


@router.get("/threats/restrictions")
async def restriction_suggestions(db: AsyncSession = Depends(get_db),
                                  _: Optional[User] = Depends(get_current_user_optional)):
    """Every listening port of a guest that no firewall restricts, with a proposed set of sources.

    Proposal: a Zoraxy route to the port -> only Zoraxy; otherwise the guest's LAN (/24) plus the networks
    already used as sources in other guest rules (e.g. the VPN). Ports the router forwards straight to the
    guest stay open (they are meant to be reachable) and are listed as such.
    """
    import ipaddress
    every = (await db.execute(select(I))).scalars().all()
    checks = {h.id: _check_of(h.removal_check) for h in every}
    zhost = zdata = None
    for h in every:
        z = (checks[h.id].get("exposure") or {}).get("zoraxy")
        if z:
            zhost, zdata = {"id": h.id, "name": h.name, "ip": h.ip_address}, z
            break
    forwards = internet.load_forwards(await crud.get_setting(db, internet.FORWARDS_KEY))
    net = internet.build([{"id": h.id, "name": h.name, "ip": h.ip_address} for h in every], forwards, zhost, zdata)
    networks = set()
    for h in every:
        for rule in (checks[h.id].get("firewall") or {}).get("rules") or []:
            src = str(rule.get("source") or "")
            if "/" in src and "," not in src and not src.startswith("+"):
                try:
                    if ipaddress.ip_network(src, strict=False).num_addresses > 1:
                        networks.add(str(ipaddress.ip_network(src, strict=False)))
                except ValueError:
                    pass
    pending = {c.inventory_id for c in (await db.execute(
        select(FirewallChange).where(FirewallChange.status == "pending"))).scalars()}
    # ports an active Vigilance change already restricts: the stored firewall data is from the last scan
    # and lags behind (for a stopped guest until it runs again), so they are not proposed a second time
    covered = {}
    for c in (await db.execute(select(FirewallChange).where(FirewallChange.status == "confirmed"))).scalars():
        try:
            for a in (json.loads(c.plan or "{}").get("allow") or []):
                key = (c.inventory_id, str(a.get("proto")), str(a.get("port")))
                when = c.finished_at or c.created_at
                covered[key] = max(covered.get(key, when), when)
        except ValueError:
            pass

    def lags_behind(h, proto, port) -> bool:
        """A confirmed change covers the port and no successful scan has read the firewall since. If a scan
        after the change still finds the port open, the rules were changed by hand: propose it again."""
        when = covered.get((h.id, proto, port))
        if not when:
            return False
        return not (h.last_scan_status == "ok" and h.last_scan_at and h.last_scan_at > when)

    from vigilance.database.models import ProxmoxNode
    from vigilance.discovery import access
    node_names = {n.id: n.name for n in (await db.execute(select(ProxmoxNode))).scalars()}
    allowed_ports = load_port_allow(await crud.get_setting(db, PORT_ALLOW_KEY))
    rows = []
    for h in every:
        if h.type not in ("lxc", "qemu"):
            continue
        # containers Vigilance reaches through `pct exec` do not need sshd for Vigilance
        pct = h.type == "lxc" and access.mode_for(node_names.get(h.proxmox_node_id)) == "pct"
        ex = checks[h.id].get("exposure") or {}
        seen = set()
        socks = []
        for _pkg, lst in (ex.get("listening") or {}).items():
            for s in lst:
                proto = "udp" if str(s.get("proto", "")).startswith("udp") else "tcp"
                port = str(s.get("port"))
                if s.get("loopback") or (proto, port) in seen or s.get("process") in SKIP_PROCESSES or port == "68":
                    continue
                seen.add((proto, port))
                socks.append((proto, port, s))
        for proto, port, s in sorted(socks, key=lambda x: (x[0], int(x[1]) if x[1].isdigit() else 0)):
            scope = address_scope(s.get("local") or "")
            gfw = ex.get("guestfw")
            docker_port = s.get("process") == "docker-proxy" or f"{proto}/{port}" in ((gfw or {}).get("docker_published") or [])
            state = combine(evaluate(checks[h.id].get("firewall"), proto, port),
                            evaluate_guest(gfw, proto, port, docker_port))
            if state["state"] in ("restricted", "blocked") or lags_behind(h, proto, port):
                continue
            entries = net["by_port"].get((h.id, proto, int(port) if port.isdigit() else -1), [])
            direct = [e for e in entries if e["via"] == "Weiterleitung"]
            zoraxy = [e for e in entries if e["via"] == "Zoraxy"]
            lan = _lan_of(h.ip_address)
            ssh_off = False
            if direct:
                sources, why, keep = [], "Der Router leitet diesen Port direkt weiter (" + direct[0]["label"] + "); er soll offen bleiben.", True
            elif zoraxy and zhost and zhost["id"] == h.id:
                # Zoraxy routes to its own host: that traffic goes over loopback/the Docker bridge and never
                # passes the Proxmox firewall, so "only Zoraxy" would only lock out direct access by IP.
                sources, keep = [], True
                why = ("Zoraxy leitet auf den eigenen Host weiter (" + ", ".join(sorted({e["label"] for e in zoraxy}))
                       + ", Loopback); eine Regel „nur Zoraxy“ würde nur den Direktzugriff per IP sperren.")
            elif zoraxy and zhost and zhost.get("ip"):
                sources = [zhost["ip"]]
                why, keep = "Wird über Zoraxy genutzt (" + ", ".join(sorted({e["label"] for e in zoraxy})) + ").", False
            elif pct and proto == "tcp" and port == "22" and (s.get("process") or "") in SSH_PROCESSES:
                # no firewall proposal: switching sshd off closes the port. Who uses SSH himself can still
                # restrict it to LAN and VPN with "Einschränken…".
                sources, keep, ssh_off = [], False, True
                why = ("Vigilance braucht SSH hier nicht (Zugang über pct). Am besten den SSH-Dienst abschalten; "
                       "wenn du selbst per SSH hineingehst, mit „Einschränken…“ auf LAN und VPN begrenzen.")
            else:
                sources = [x for x in [lan] if x] + sorted(n for n in networks if n != lan)
                why, keep = ("SSH: nur aus LAN und VPN." if port == "22" else "Keine Route bekannt: nur aus dem LAN und den Netzen aus anderen Regeln."), False
            allow_note = allowed_ports.get(f"{h.id}/{proto}/{port}")
            if allow_note is not None:  # allowed on purpose: stays open, not proposed
                sources, keep, ssh_off = [], True, False
                why = "Bewusst zugelassen: " + allow_note
            rows.append({
                "host": {"id": h.id, "name": h.name, "ip": h.ip_address, "type": h.type, "vmid": h.vmid},
                "proto": proto, "port": port, "process": s.get("process") or "", "scope": scope, "docker": docker_port,
                "state": state["state"], "internet": any(e["internet"] for e in entries),
                "sources": sources, "why": why, "keep_open": keep, "pending": h.id in pending,
                "ssh_off": ssh_off,
                "allowed": allow_note is not None, "allow_note": allow_note or "",
            })
    rows.sort(key=lambda r: (r["keep_open"], not r["internet"], r["host"]["name"], r["proto"], int(r["port"]) if r["port"].isdigit() else 0))
    return {"rows": rows, "zoraxy_ip": zhost["ip"] if zhost else None, "ssh_weak": ssh_weak_hosts(every, checks)}


def ssh_weak_hosts(every, checks) -> list:
    """Containers and VMs whose SSH server listens and lets someone log in without a key."""
    from vigilance.discovery.exposure import sshd_listening, sshd_weaknesses
    out = []
    for h in every:
        if h.type not in ("lxc", "qemu") or h.status != "running":
            continue
        ex = checks[h.id].get("exposure") or {}
        weak = sshd_weaknesses(ex)
        if weak and sshd_listening(ex):
            out.append({"host": {"id": h.id, "name": h.name, "ip": h.ip_address, "type": h.type, "vmid": h.vmid},
                        "issues": weak})
    out.sort(key=lambda x: x["host"]["name"])
    return out
