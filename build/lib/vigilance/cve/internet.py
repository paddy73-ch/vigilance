"""What is reachable from the internet?

Two inputs:

* the router's port forwards, entered by hand under Verwaltung → Einstellungen (setting
  ``internet.forwards``: name, protocol, ports, target IP); Vigilance does not log in to the router;
* Zoraxy's routes and access rules, read by the exposure check on the host that runs Zoraxy.

A Zoraxy route is reachable from the internet if a forward sends 80 or 443 to the Zoraxy host and the
route's access rule does not restrict it to private addresses. Country lists are shown as such: they
narrow the audience but are no protection against an attacker with a server in an allowed country.
"""

import ipaddress
import json
import re
from typing import Dict, List, Optional, Tuple

FORWARDS_KEY = "internet.forwards"


def parse_ports(text: str) -> List[Tuple[int, int]]:
    out = []
    for part in re.split(r"[,\s]+", str(text or "")):
        if not part:
            continue
        m = re.fullmatch(r"(\d+)(?:[-:](\d+))?", part)
        if m:
            a = int(m.group(1))
            b = int(m.group(2) or a)
            if 0 < a <= b <= 65535:
                out.append((a, b))
    return out


def port_in(port, ranges: List[Tuple[int, int]]) -> bool:
    try:
        p = int(port)
    except (TypeError, ValueError):
        return False
    return any(a <= p <= b for a, b in ranges)


def load_forwards(raw: Optional[str]) -> List[dict]:
    try:
        data = json.loads(raw) if raw else []
    except ValueError:
        return []
    out = []
    for f in data if isinstance(data, list) else []:
        if isinstance(f, dict) and f.get("target") and parse_ports(f.get("ports")):
            out.append({"name": str(f.get("name") or "")[:64], "proto": str(f.get("proto") or "TCP").upper()[:8],
                        "ports": str(f.get("ports"))[:64], "target": str(f.get("target")).strip()[:64]})
    return out


def _private(net: str) -> bool:
    try:
        n = ipaddress.ip_network(net.strip(), strict=False)
    except ValueError:
        return False
    return n.is_private or n.is_loopback or n.is_link_local


def access_of(filt: Optional[dict]) -> dict:
    """Classify a Zoraxy access rule: lan (private sources only), ips (some public IPs), countries, open."""
    if not filt:
        return {"kind": "open", "text": "keine Zugriffsregel gefunden"}
    name = filt.get("name") or "?"
    if filt.get("wl"):
        cc, ips = filt.get("wl_cc") or [], filt.get("wl_ip") or []
        public_ips = [i for i in ips if not _private(i)]
        if not cc and not public_ips:
            return {"kind": "lan", "text": f"nur LAN/VPN (Regel „{name}“)"}
        if not cc:
            return {"kind": "ips", "text": f"nur bestimmte Adressen: {', '.join(public_ips)} (Regel „{name}“)"}
        text = f"nur aus {', '.join(c.upper() for c in cc)}"
        if public_ips:
            text += f" und von {', '.join(public_ips)}"
        return {"kind": "countries", "text": text + f" (Regel „{name}“)"}
    if filt.get("bl") and (filt.get("bl_cc") or filt.get("bl_ip")):
        blocked = [c.upper() for c in filt.get("bl_cc") or []] + list(filt.get("bl_ip") or [])
        return {"kind": "open", "text": f"alle ausser {', '.join(blocked)} (Regel „{name}“)"}
    return {"kind": "open", "text": f"ohne Einschränkung (Regel „{name}“)"}


AUTH = {0: None, 1: "Basic Auth", 2: "Forward Auth", 3: "OAuth2"}


def build(hosts: List[dict], forwards: List[dict], zoraxy_host: Optional[dict], zoraxy: Optional[dict]) -> dict:
    """hosts: [{id, name, ip}]. Returns {entries: [...], by_port: {(host_id, port): [entry]}}.

    Each entry: via (Weiterleitung / Zoraxy), label, target host id/name, port, internet (bool), access.
    """
    by_ip = {h["ip"]: h for h in hosts if h.get("ip")}
    entries: List[dict] = []
    zoraxy_public = False
    for f in forwards:
        target = by_ip.get(f["target"])
        ranges = parse_ports(f["ports"])
        if zoraxy_host and f["target"] == zoraxy_host.get("ip") and (port_in(443, ranges) or port_in(80, ranges)):
            zoraxy_public = True
        for a, b in ranges:
            for proto in (["tcp", "udp"] if f["proto"] in ("BOTH", "TCP/UDP", "ALL") else [f["proto"].lower()]):
                entries.append({
                    "via": "Weiterleitung", "label": f["name"] or f"{f['proto']} {f['ports']}",
                    "host_id": target["id"] if target else None,
                    "host_name": target["name"] if target else f["target"],
                    "proto": proto, "ports": [a, b], "internet": True,
                    "access": {"kind": "open", "text": "Router leitet weiter"}, "auth": None,
                })
    if zoraxy and zoraxy_host:
        filters = zoraxy.get("filters") or {}
        for r in zoraxy.get("routes") or []:
            if r.get("disabled"):
                continue
            acc = access_of(filters.get(r.get("filter") or "default"))
            domain = r.get("domain") or "?"
            if domain == "/":
                domain = "Standardseite (unbekannte Domains)"
            for origin in r.get("origins") or []:
                host, _, port = str(origin).rpartition(":")
                if not port.isdigit():
                    host, port = origin, None
                host = host.split("//")[-1]
                target = by_ip.get(host)
                internal = target is None  # localhost, Docker container name ... on the Zoraxy host
                entries.append({
                    "via": "Zoraxy", "label": domain, "aliases": r.get("aliases") or [],
                    "host_id": (target or zoraxy_host)["id"], "host_name": (target or zoraxy_host)["name"],
                    "origin": origin, "proto": "tcp",
                    "ports": [int(port), int(port)] if port and not internal else None,
                    "internet": zoraxy_public and acc["kind"] != "lan", "access": acc,
                    "auth": AUTH.get(r.get("auth") or 0, "Anmeldung"),
                })
    by_port: Dict[Tuple[int, str, int], List[dict]] = {}
    for e in entries:
        if e["host_id"] is None or not e["ports"]:
            continue
        for p in range(e["ports"][0], min(e["ports"][1], e["ports"][0] + 2000) + 1):
            by_port.setdefault((e["host_id"], e["proto"], p), []).append(e)
    return {"entries": entries, "by_port": by_port, "zoraxy_public": zoraxy_public,
            "zoraxy_host": zoraxy_host["name"] if zoraxy_host else None}
