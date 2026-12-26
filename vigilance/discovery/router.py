"""The internet router (ASUS / Asuswrt): firmware, firewall, port forwards and what listens on the WAN.

Read-only over SSH with Vigilance's own key (the router's admin account; Asuswrt has no read-only
login, so this key can change the router - see README). Settings ``router.config``: host, port, user,
enabled. The last result is stored in ``router.state``.

Firmware vulnerabilities come from NVD by CPE (``cpe:2.3:o:asus:<model>_firmware``) plus CISA KEV.
NVD maps only part of ASUS's advisories to CPEs, so "nothing found" is not "nothing there".
"""

import json
import logging
import re
from datetime import datetime
from typing import Dict, List, Optional, Tuple

import httpx

from vigilance.discovery.ssh import DEFAULT_KEY_PATH, DEFAULT_KNOWN_HOSTS, get_ssh_pool

logger = logging.getLogger(__name__)

CONFIG_KEY = "router.config"
STATE_KEY = "router.state"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVRAM_KEYS = ("productid", "firmver", "buildno", "extendno", "fw_enable_x", "upnp_enable", "wan0_upnp_enable", "upnp_secure",
              "misc_http_x", "misc_httpsport_x", "sshd_enable", "sshd_pass", "wgs_enable", "wgs_port",
              "ipsec_server_enable", "vts_enable_x", "vts_rulelist", "wan0_ipaddr")

SCRIPT = "\n".join([
    # Asuswrt's shell over SSH: no "command -v", and "sh -s" crashes; the script is sent as the command
    "nvram get productid >/dev/null 2>&1 || { echo '@nonvram'; exit 0; }",
    *[f"printf '@nv {k}=%s\\n' \"$(nvram get {k} 2>/dev/null)\"" for k in NVRAM_KEYS],
    "echo \"@input_policy $(iptables -S INPUT 2>/dev/null | sed -n 's/^-P INPUT //p')\"",
    "echo \"@input_rules $(iptables -S INPUT 2>/dev/null | grep -c '^-A')\"",
    "echo \"@upnpd $(ps 2>/dev/null | grep -c '[m]iniupnpd')\"",
    "for c in INPUT PTCSRVWAN WGSI; do iptables -S $c 2>/dev/null | grep '^-A' | sed 's/^/@rule /'; done",
    "iptables -t nat -S VSERVER 2>/dev/null | sed 's/^/@nat /'",
    "iptables -t nat -S VUPNP 2>/dev/null | grep '^-A' | sed 's/^/@upnp /'",
    "netstat -tulnp 2>/dev/null | sed 's/^/@ns /'",
])


def firmware_version(nv: dict) -> Optional[str]:
    """3.0.0.4 + 388 + 24386-ge5aa6f3 -> 3.0.0.4.388.24386 (NVD's notation)."""
    fw, build = nv.get("firmver") or "", nv.get("buildno") or ""
    ext = re.match(r"\d+", nv.get("extendno") or "")
    if not fw or not build:
        return None
    return ".".join(x for x in (fw, build, ext.group(0) if ext else "") if x)


def parse(output: str) -> dict:
    nv, nat, upnp, listen, in_rules = {}, [], [], [], []
    upnpd = None
    policy, rules = None, None
    for line in (output or "").splitlines():
        if line.strip() == "@nonvram":
            return {"supported": False}
        if line.startswith("@nv "):
            k, _, v = line[4:].partition("=")
            nv[k] = v.strip()
        elif line.startswith("@input_policy "):
            policy = line.split(" ", 1)[1].strip() or None
        elif line.startswith("@input_rules "):
            rules = int(line.split(" ", 1)[1].strip() or 0)
        elif line.startswith("@upnpd "):
            upnpd = line.split(" ", 1)[1].strip() not in ("", "0")
        elif line.startswith("@rule "):
            in_rules.append(line[6:].strip())
        elif line.startswith("@nat -A VSERVER"):
            m = re.search(r"-p (\w+).*--dport (\S+).*--to-destination (\S+)", line)
            if m:
                nat.append({"proto": m.group(1), "port": m.group(2), "target": m.group(3)})
        elif line.startswith("@upnp "):
            upnp.append(line[6:].strip())
        elif line.startswith("@ns "):
            parts = line[4:].split()
            if len(parts) >= 4 and parts[0] in ("tcp", "udp", "tcp6", "udp6"):
                local = parts[3]
                prog = next((p for p in parts[5:] if "/" in p), "-")
                listen.append({"proto": parts[0], "local": local, "process": prog.split("/", 1)[-1].rstrip(":") or "-"})
    wan_ip = nv.get("wan0_ipaddr") or ""
    on_wan, seen = [], set()
    for s in listen:
        addr = s["local"].rpartition(":")[0]
        if addr in ("0.0.0.0", "::", ":::", "*", "") or (wan_ip and addr == wan_ip):
            port = s["local"].rpartition(":")[2]
            key = (s["proto"].rstrip("6"), port, s["process"])
            if key in seen:  # same service on IPv4 and IPv6
                continue
            seen.add(key)
            on_wan.append({**s, "proto": s["proto"].rstrip("6"), "port": port, "address": addr or "*"})
    fw_on = nv.get("fw_enable_x") == "1"
    wan_open = wan_allowed(in_rules)
    if wan_open is None and (not fw_on or (policy or "").upper() == "ACCEPT"):
        exposed = on_wan  # nothing drops at the end: every service on all/WAN addresses is reachable
    else:
        allowed = wan_open or set()
        exposed = [s for s in on_wan if (s["proto"].rstrip("6"), s["port"]) in allowed]
    return {
        "supported": True, "model": nv.get("productid"), "firmware": firmware_version(nv),
        "firmware_raw": "_".join(x for x in (nv.get("firmver"), nv.get("buildno"), nv.get("extendno")) if x),
        "firewall": {"enabled": fw_on, "input_policy": policy, "input_rules": rules},
        "web_from_wan": nv.get("misc_http_x") == "1", "ssh": {"mode": nv.get("sshd_enable"), "password": nv.get("sshd_pass") == "1"},
        # the web UI switch is per WAN (wan0_upnp_enable); the global upnp_enable can be a leftover.
        # Running miniupnpd decides if known.
        "upnp": {"enabled": upnpd if upnpd is not None else (nv.get("wan0_upnp_enable", nv.get("upnp_enable")) == "1"),
                 "secure": nv.get("upnp_secure") == "1", "mappings": upnp},
        "wireguard": {"enabled": nv.get("wgs_enable") == "1", "port": nv.get("wgs_port")},
        "forwards": nat, "wan_services": on_wan, "exposed": exposed,
    }


def open_from_internet(state: dict, router_ip: Optional[str], names: Dict[str, str]) -> List[dict]:
    """Everything reachable from the internet through the router: its port forwards (to the router itself
    or to a host in the LAN) and the router's own services its firewall lets in. One entry per proto/port."""
    out, seen = [], set()
    services = {(x["proto"].rstrip("6"), str(x["port"])): x for x in state.get("exposed") or []}
    wg = (state.get("wireguard") or {})
    for f in state.get("forwards") or []:
        proto, port = f["proto"].lower().rstrip("6"), str(f["port"])
        target = str(f["target"]).split(":")[0]  # --to-destination may carry a port
        key = (proto, port)
        if key in seen:
            continue
        seen.add(key)
        on_router = bool(router_ip) and target == router_ip
        what = None
        if on_router and wg.get("enabled") and port == str(wg.get("port")) and proto == "udp":
            what = "WireGuard-Server des Routers"
        elif on_router and key in services:
            what = services[key].get("process")
        out.append({"proto": proto, "port": port, "target": "Router" if on_router else target,
                    "name": what if on_router else names.get(target), "via": "Weiterleitung"})
    for key, x in services.items():
        if key in seen:
            continue
        seen.add(key)
        what = ("WireGuard-Server des Routers" if wg.get("enabled") and key == ("udp", str(wg.get("port")))
                else x.get("process"))
        out.append({"proto": key[0], "port": key[1], "target": "Router", "name": what, "via": "Dienst des Routers"})
    return sorted(out, key=lambda e: (e["proto"], int(e["port"]) if e["port"].isdigit() else 0, e["port"]))


def _ports(rule: str) -> List[str]:
    m = re.search(r"--dports? (\S+)", rule)
    if not m:
        return []
    out = []
    for part in m.group(1).split(","):
        if ":" in part:
            a, b = part.split(":", 1)
            if a.isdigit() and b.isdigit() and int(b) - int(a) <= 2000:
                out += [str(p) for p in range(int(a), int(b) + 1)]
        elif part.isdigit():
            out.append(part)
    return out


def wan_allowed(rules: List[str]) -> Optional[set]:
    """Ports open from the WAN by the router's INPUT rules (Asuswrt: policy ACCEPT, final "-j DROP").

    Returns None if the INPUT chain has no final DROP (then everything is reachable). Rules bound to the
    LAN bridge or loopback (-i br0 / -i lo), for answers only (ESTABLISHED, sport 67 -> 68) or for ICMP are
    not counted; ACCEPT rules in PTCSRVWAN and WGSI (WireGuard) are.
    """
    if not any(re.fullmatch(r"-A INPUT -j (DROP|logdrop)", r) for r in rules):
        return None
    allowed = set()
    for r in rules:
        if not re.search(r"-j ACCEPT$", r) or not re.match(r"-A (INPUT|PTCSRVWAN|WGSI) ", r):
            continue
        if re.search(r"(?<!! )-i (br\d*|lo|wgs\d+)\b", r) or "--state RELATED" in r or "--sport 67" in r:
            continue
        m = re.search(r"-p (tcp|udp)\b", r)
        for port in _ports(r):
            for proto in ([m.group(1)] if m else ["tcp", "udp"]):
                allowed.add((proto, port))
    return allowed


def _vt(v: str) -> Tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v or ""))


def affected(version: str, match: dict) -> Optional[bool]:
    """Does an NVD cpeMatch apply to this firmware version? None if it cannot be told."""
    crit = match.get("criteria", "")
    parts = crit.split(":")
    exact = parts[5] if len(parts) > 5 else "*"
    v = _vt(version)
    if exact not in ("*", "-"):
        return _vt(exact) == v
    lo_in, lo_ex = match.get("versionStartIncluding"), match.get("versionStartExcluding")
    hi_ex, hi_in = match.get("versionEndExcluding"), match.get("versionEndIncluding")
    if not any((lo_in, lo_ex, hi_ex, hi_in)):
        return None
    # ASUS runs parallel lines (3.0.0.4.x release, 9.0.0.4.x beta); NVD lists a bound per line without a
    # start, so "< 9.0.0.4.386" would wrongly match every 3.0.0.4 release. Only compare within one line.
    line = v[:4]
    bounds = [b for b in (lo_in, lo_ex, hi_ex, hi_in) if b]
    if any(_vt(b)[:4] != line for b in bounds):
        return False
    if lo_in and v < _vt(lo_in):
        return False
    if lo_ex and v <= _vt(lo_ex):
        return False
    if hi_ex and v >= _vt(hi_ex):
        return False
    if hi_in and v > _vt(hi_in):
        return False
    return True


async def nvd_fetch(cpe: str) -> dict:
    """NVD's answer for all CVEs that match a CPE (virtualMatchString); raises RuntimeError when NVD fails."""
    # one small query: no API key needed (an invalid key makes NVD answer 404 for everything)
    headers = {"Accept": "application/json", "User-Agent": "Vigilance/1.0"}
    # NVD answers 404 when the colons of the CPE are percent-encoded: build the query by hand, and fall
    # back to curl like the NVD source does (vigilance/cve/nvd.py)
    # NVD sometimes answers 404 for valid queries (seen through Cloudflare); try a few times
    import asyncio
    url = f"{NVD_URL}?virtualMatchString={cpe}&resultsPerPage=500"
    data, last = None, None
    from vigilance.cve import nvd
    for attempt in range(3):
        try:
            await nvd.throttle(keyless=True)  # shares NVD's rate limit with the CVE sync
            async with httpx.AsyncClient(timeout=60, headers=headers, trust_env=False) as client:
                r = await client.get(url)
            if r.status_code in nvd.RATE_STATUSES:
                last = RuntimeError(f"NVD: {r.status_code} (zu viele Anfragen)")
                await asyncio.sleep(nvd.backoff_seconds(r, attempt))
                continue
            if r.status_code == 404:
                data = await _curl_json(url, headers)
            else:
                r.raise_for_status()
                data = r.json()
            break
        except Exception as exc:
            last = exc
            await asyncio.sleep(3 * (attempt + 1))
    if data is None:
        raise RuntimeError(str(last))
    return data


async def firmware_cves(model: str, version: str) -> List[dict]:
    """NVD entries for the model's firmware that apply to ``version`` (or cannot be narrowed down)."""
    data = await nvd_fetch(f"cpe:2.3:o:asus:{model.lower()}_firmware")
    out = []
    for item in data.get("vulnerabilities") or []:
        c = item.get("cve") or {}
        verdicts = []
        for conf in c.get("configurations") or []:
            for node in conf.get("nodes") or []:
                for m in node.get("cpeMatch") or []:
                    if f"{model.lower()}_firmware" in m.get("criteria", "") and m.get("vulnerable"):
                        verdicts.append(affected(version, m))
        if True in verdicts:
            state = "affected"
        elif None in verdicts:
            state = "unclear"
        else:
            continue
        metrics = c.get("metrics") or {}
        score, sev = None, None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
            if metrics.get(key):
                d = metrics[key][0].get("cvssData") or {}
                score, sev = d.get("baseScore"), d.get("baseSeverity") or metrics[key][0].get("baseSeverity")
                break
        desc = next((d["value"] for d in c.get("descriptions") or [] if d.get("lang") == "en"), "")
        out.append({"id": c.get("id"), "state": state, "score": score, "severity": sev, "summary": desc[:300]})
    return out


async def _curl_json(url: str, headers: dict) -> dict:
    import asyncio
    args = ["curl", "-fsS", "--max-time", "60"]
    for k, v in headers.items():
        args += ["-H", f"{k}: {v}"]
    proc = await asyncio.create_subprocess_exec(*args, url, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    out, err = await proc.communicate()
    if proc.returncode:
        raise RuntimeError(f"curl {proc.returncode}: {err.decode(errors='replace')[:120]}")
    return json.loads(out)


def check(cfg: dict) -> dict:
    """SSH to the router and read its state (blocking; run in a thread)."""
    pool = get_ssh_pool()
    client = pool.get_client(cfg["host"], int(cfg.get("port") or 22), cfg["user"], cfg.get("key_path") or DEFAULT_KEY_PATH,
                             cfg.get("known_hosts") or DEFAULT_KNOWN_HOSTS, 30)
    res = client.run_command(SCRIPT, timeout=60)
    if not res.success and not res.stdout:
        return {"error": res.stderr or "Keine Verbindung zum Router"}
    return parse(res.stdout)


async def refresh(db) -> dict:
    """Read the router, look up firmware CVEs, store the result in router.state."""
    import asyncio
    from vigilance.database import crud
    from vigilance.database.models import KevEntry
    from sqlalchemy import select
    raw = await crud.get_setting(db, CONFIG_KEY)
    cfg = json.loads(raw) if raw else {}
    if not cfg.get("enabled") or not cfg.get("host") or not cfg.get("user"):
        return {"configured": False}
    state = await asyncio.to_thread(check, cfg)
    state["checked_at"] = datetime.utcnow().isoformat() + "Z"
    from vigilance.cve.sync import _source_enabled
    if state.get("supported") and state.get("model") and state.get("firmware") and not _source_enabled("nvd"):
        state["cves_error"] = "NVD-Quelle ist ausgeschaltet (Verwaltung → Quellen); Lücken der Firmware nicht geprüft."
    elif state.get("supported") and state.get("model") and state.get("firmware"):
        try:
            cves = await firmware_cves(state["model"], state["firmware"])
            ids = [c["id"] for c in cves]
            kev = {k.cve_id: k for k in (await db.execute(select(KevEntry).where(KevEntry.cve_id.in_(ids or [""])))).scalars()}
            for c in cves:
                c["kev"] = c["id"] in kev
            state["cves"] = cves
        except Exception as exc:
            state["cves_error"] = f"NVD nicht erreichbar: {exc}"[:200]
    await crud.set_setting(db, STATE_KEY, json.dumps(state), "Letzte Prüfung des Routers")
    await db.commit()
    return state
