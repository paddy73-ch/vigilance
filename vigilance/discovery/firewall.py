"""Proxmox firewall rules for a host: what already protects a listening port? (read-only)

Read through the Proxmox API with Vigilance's token:

* guests (LXC/VM): ``/nodes/{node}/{lxc|qemu}/{vmid}/firewall/options|rules`` (VM.Audit) and the
  ``firewall=1`` flag of each network interface from the guest config;
* the node itself and the datacenter: ``/nodes/{node}/firewall/...`` and ``/cluster/firewall/...``
  (need Sys.Audit; without it the node shows "Firewall nicht lesbar").

``evaluate`` answers, for one protocol and port: is the port open to all, only to some sources,
blocked, or is there no firewall in front of it. Rules are read top down; the first matching rule
decides (as in iptables/nftables). Unknown macros, IP sets and aliases are shown, not resolved.
"""

import logging
from typing import List, Optional

from vigilance.discovery.proxmox import create_proxmox_client

logger = logging.getLogger(__name__)

# Proxmox macros that open plain ports (the common ones); others are shown as "unbekannt"
MACROS = {
    "SSH": [("tcp", "22")], "HTTP": [("tcp", "80")], "HTTPS": [("tcp", "443")],
    "Web": [("tcp", "80"), ("tcp", "443")], "DNS": [("tcp", "53"), ("udp", "53")],
    "NTP": [("udp", "123")], "SMTP": [("tcp", "25")], "SMTPS": [("tcp", "465")],
    "Submission": [("tcp", "587")], "IMAP": [("tcp", "143")], "IMAPS": [("tcp", "993")],
    "POP3": [("tcp", "110")], "POP3S": [("tcp", "995")], "MySQL": [("tcp", "3306")],
    "PostgreSQL": [("tcp", "5432")], "SNMP": [("udp", "161"), ("udp", "162")],
    "Telnet": [("tcp", "23")], "FTP": [("tcp", "21")], "RDP": [("tcp", "3389")],
    "VNC": [("tcp", "5900")], "Squid": [("tcp", "3128")], "Rsync": [("tcp", "873")],
    "SMB": [("tcp", "445"), ("tcp", "139"), ("udp", "137"), ("udp", "138")],
    "Ping": [], "ICMP": [],
}
# Proxmox opens these on the node for "management hosts" when the input policy drops
MANAGEMENT_PORTS = [("tcp", "8006"), ("tcp", "22"), ("tcp", "3128"), ("tcp", "5900:5999")]


def _port_in(port: str, spec: Optional[str]) -> bool:
    if not spec:
        return True
    try:
        p = int(port)
    except ValueError:
        return False
    for part in str(spec).split(","):
        part = part.strip()
        if ":" in part:
            lo, hi = part.split(":", 1)
            if lo.isdigit() and hi.isdigit() and int(lo) <= p <= int(hi):
                return True
        elif part.isdigit() and int(part) == p:
            return True
    return False


def _match(rule: dict, proto: str, port: str) -> Optional[bool]:
    """True/False whether an IN rule applies to proto/port; None if that cannot be told (unknown macro)."""
    macro = rule.get("macro")
    if macro:
        if macro not in MACROS:
            return None
        return any(p == proto and _port_in(port, spec) for p, spec in MACROS[macro])
    rp = (rule.get("proto") or "").lower()
    if rp and rp != proto:
        return False
    return _port_in(port, rule.get("dport"))


def _label(rule: dict) -> str:
    what = rule.get("macro") or "/".join(x for x in (rule.get("proto"), rule.get("dport")) if x) or "alles"
    src = rule.get("source") or "alle"
    text = f"{rule.get('action')} {what} von {src}"
    if rule.get("iface"):
        text += f" ({rule['iface']})"
    return text + (f" – {rule['comment'].strip()}" if rule.get("comment") else "")


def evaluate(fw: Optional[dict], proto: str, port: str) -> dict:
    """{state, allowed, notes}. state: open | restricted | blocked | none | unknown."""
    if not fw:
        return {"state": "unknown", "allowed": [], "notes": ["Firewall nicht geprüft"]}
    if fw.get("error"):
        return {"state": "unknown", "allowed": [], "notes": [fw["error"]]}
    cluster = fw.get("cluster") or {}
    if cluster.get("readable") and not cluster.get("enable"):
        return {"state": "none", "allowed": [], "notes": ["Firewall im Datacenter ausgeschaltet"]}
    if not fw.get("enable"):
        return {"state": "none", "allowed": [], "notes": ["Firewall für diesen Host ausgeschaltet"]}
    if fw.get("kind") == "guest" and fw.get("nic_firewall") is False:
        return {"state": "none", "allowed": [], "notes": ["Firewall an der Netzwerkkarte nicht aktiviert (firewall=1 fehlt)"]}

    allowed: List[dict] = []
    notes: List[str] = []
    if not cluster.get("readable") and fw.get("kind") == "guest":
        notes.append("ob die Firewall im Datacenter eingeschaltet ist, ist nicht lesbar")
    decided = None
    for rule in fw.get("rules") or []:
        if (rule.get("type") or "").lower() != "in" or not rule.get("enable", 1):
            continue
        m = _match(rule, proto, port)
        if m is False:
            continue
        if m is None:
            notes.append("Regel mit unbekanntem Makro: " + _label(rule))
            continue
        action = (rule.get("action") or "").upper()
        if "(" in action and action.endswith(")"):  # file syntax "SSH(ACCEPT)"
            action = action.split("(", 1)[1][:-1]
        if action == "ACCEPT":
            if not rule.get("source"):
                decided = "open"
                allowed.append({"source": "alle", "rule": _label(rule)})
                break
            allowed.append({"source": rule["source"], "rule": _label(rule)})
        elif action in ("DROP", "REJECT"):
            if not rule.get("source"):
                decided = "closed"
                notes.append("übrige Zugriffe gesperrt: " + _label(rule))
                break
            notes.append("gesperrt: " + _label(rule))
        elif action:  # security group: "GROUP name" or a group name
            notes.append("Sicherheitsgruppe nicht ausgewertet: " + _label(rule))
    if decided is None:
        policy = (fw.get("policy_in") or "DROP").upper()
        decided = "open" if policy == "ACCEPT" else "closed"
        notes.append(f"Standard für eingehenden Verkehr: {policy}")
        if decided == "closed" and fw.get("kind") == "node" and any(
                p == proto and _port_in(port, spec) for p, spec in MANAGEMENT_PORTS):
            allowed.append({"source": "Management-Hosts",
                            "rule": "Proxmox-Standardregel für die Verwaltung (IP-Set „management“)"})
    if decided == "open":
        state = "open"
    else:
        state = "restricted" if allowed else "blocked"
    return {"state": state, "allowed": allowed, "notes": notes}


def _nic_firewall(config: dict) -> Optional[bool]:
    nets = [v for k, v in config.items() if k.startswith("net") and k[3:].isdigit()]
    if not nets:
        return None
    return any("firewall=1" in str(v) for v in nets)


async def read_firewall(node: Optional[str], inv_type: str, vmid: Optional[int]) -> Optional[dict]:
    """Firewall options and IN rules for a guest or the node. None if there is no Proxmox node."""
    if not node:
        return None
    client = await create_proxmox_client(node)
    if client is None:
        return None
    out: dict = {}
    async with client:
        async def get(path):
            return (await client._request("GET", "/api2/json" + path)).get("data")

        try:
            opts = await get("/cluster/firewall/options") or {}
            out["cluster"] = {"readable": True, "enable": bool(int(opts.get("enable", 0) or 0)),
                              "policy_in": opts.get("policy_in")}
            cluster_rules = await get("/cluster/firewall/rules") or []
        except Exception as exc:
            out["cluster"] = {"readable": False, "error": _short(exc)}
            cluster_rules = None
        try:
            if inv_type in ("lxc", "qemu", "vm") and vmid:
                kind = "lxc" if inv_type == "lxc" else "qemu"
                base = f"/nodes/{node}/{kind}/{vmid}"
                opts = await get(base + "/firewall/options") or {}
                rules = await get(base + "/firewall/rules") or []
                config = await get(base + "/config") or {}
                out.update(kind="guest", enable=bool(int(opts.get("enable", 0) or 0)),
                           policy_in=opts.get("policy_in") or "DROP", rules=_clean(rules),
                           nic_firewall=_nic_firewall(config))
            else:
                if cluster_rules is None:
                    out.update(kind="node", error="Firewall des Proxmox-Hosts nicht lesbar (Token braucht Sys.Audit)")
                    return out
                opts = await get(f"/nodes/{node}/firewall/options") or {}
                rules = await get(f"/nodes/{node}/firewall/rules") or []
                # host rules first, then the datacenter rules (host level takes precedence)
                out.update(kind="node", enable=bool(int(opts.get("enable", 1) or 0)),
                           policy_in=(out["cluster"].get("policy_in") or "DROP"),
                           rules=_clean(rules) + _clean(cluster_rules))
        except Exception as exc:
            out["error"] = "Firewall nicht lesbar: " + _short(exc)
    return out


def _clean(rules: list) -> list:
    keep = ("type", "action", "macro", "proto", "dport", "source", "dest", "iface", "comment", "enable", "pos")
    return [{k: r.get(k) for k in keep if r.get(k) not in (None, "")} for r in sorted(rules, key=lambda r: r.get("pos", 0))]


def _short(exc: Exception) -> str:
    text = str(exc)
    if "Permission check failed" in text or "403" in text:
        return "keine Berechtigung"
    return text[:120]
