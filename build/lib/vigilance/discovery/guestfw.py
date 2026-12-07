"""Firewall inside a host: nftables (also iptables-nft and ufw, which write nftables rules) and Docker.

The exposure check sends ``nft -j list ruleset``. ``reduce_ruleset`` keeps what matters for incoming
connections (base chains on the input hook, Docker's DOCKER-USER chain and the ports Docker publishes),
``evaluate_guest`` answers for one protocol/port like the Proxmox evaluator in firewall.py.

Only simple rules are understood: protocol, destination port, source address, input interface "lo",
connection state, accept/drop/reject. Anything else (jumps, sets by name, marks ...) is listed as "nicht
ausgewertet" instead of guessed. Tables Proxmox generates for its own firewall are skipped.
"""

from typing import Any, List, Optional

SKIP_TABLE_PREFIX = ("proxmox-firewall",)


def _val(right: Any) -> List[str]:
    """nft JSON right-hand side -> list of plain values ('22', '80-90', '10.0.0.0/8')."""
    if isinstance(right, (str, int)):
        return [str(right)]
    if isinstance(right, dict):
        if "set" in right:
            out = []
            for item in right["set"]:
                out += _val(item)
            return out
        if "range" in right:
            a, b = right["range"]
            return [f"{a}-{b}"]
        if "prefix" in right:
            return [f"{right['prefix']['addr']}/{right['prefix']['len']}"]
    return []


def _rule(exprs: list) -> dict:
    """Simplify one rule to {proto, dports, saddr, iif_lo, ct, verdict, unknown}."""
    r: dict = {"proto": None, "dports": None, "saddr": None, "iif_lo": False, "ct_established": False,
               "verdict": None, "unknown": []}
    for e in exprs:
        if "match" in e:
            m = e["match"]
            left, right, op = m.get("left") or {}, m.get("right"), m.get("op", "==")
            if "payload" in left:
                pl = left["payload"]
                field, proto = pl.get("field"), pl.get("protocol")
                if field == "dport" and proto in ("tcp", "udp") and op in ("==", "in"):
                    r["proto"], r["dports"] = proto, _val(right)
                    continue
                if field == "saddr" and proto in ("ip", "ip6") and op in ("==", "in"):
                    r["saddr"] = _val(right)
                    continue
                if field == "protocol" or field == "nexthdr":
                    vals = _val(right)
                    if op in ("==", "in") and vals and all(v in ("tcp", "udp") for v in vals) and len(vals) == 1:
                        r["proto"] = vals[0]
                        continue
            if "meta" in left:
                key = left["meta"].get("key")
                if key in ("iifname", "iif") and _val(right) == ["lo"] and op == "==":
                    r["iif_lo"] = True
                    continue
                if key == "l4proto" and op in ("==", "in") and len(_val(right)) == 1:
                    r["proto"] = _val(right)[0]
                    continue
            if "ct" in left and left["ct"].get("key") == "state":
                vals = set(_val(right))
                if vals and vals <= {"established", "related"}:
                    r["ct_established"] = True
                    continue
            r["unknown"].append(op + " " + str(left)[:60])
        elif any(k in e for k in ("counter", "log", "comment", "limit")):
            continue
        elif "accept" in e:
            r["verdict"] = "accept"
        elif "drop" in e:
            r["verdict"] = "drop"
        elif "reject" in e:
            r["verdict"] = "reject"
        elif "return" in e:
            r["verdict"] = "return"
        elif "jump" in e or "goto" in e:
            r["verdict"] = "jump " + (e.get("jump") or e.get("goto") or {}).get("target", "?")
        else:
            r["unknown"].append(next(iter(e), "?"))
    return r


def reduce_ruleset(data: Optional[dict]) -> Optional[dict]:
    """Keep the input base chains, DOCKER-USER and Docker-published ports from ``nft -j list ruleset``."""
    if not data or "nftables" not in data:
        return None
    items = data["nftables"]
    chains, rules = {}, {}
    published = []
    for it in items:
        if "chain" in it:
            c = it["chain"]
            if str(c.get("table", "")).startswith(SKIP_TABLE_PREFIX):
                continue
            key = (c.get("family"), c.get("table"), c.get("name"))
            chains[key] = {"family": c.get("family"), "table": c.get("table"), "name": c.get("name"),
                           "hook": c.get("hook"), "type": c.get("type"), "policy": c.get("policy"),
                           "prio": c.get("prio")}
        elif "rule" in it:
            rr = it["rule"]
            if str(rr.get("table", "")).startswith(SKIP_TABLE_PREFIX):
                continue
            key = (rr.get("family"), rr.get("table"), rr.get("chain"))
            rules.setdefault(key, []).append(rr.get("expr") or [])
            # Docker publishes ports with DNAT rules in the nat table, chain DOCKER
            if rr.get("chain") == "DOCKER" and rr.get("table") == "nat":
                text = str(rr.get("expr")).lower()
                if "dnat" in text:  # native {"dnat": ...} or iptables-nft {"xt": {"name": "DNAT"}}
                    simple = _rule([e for e in rr.get("expr") or [] if "dnat" not in e and "xt" not in e])
                    if simple["proto"] and simple["dports"]:
                        for p in simple["dports"]:
                            published.append(f"{simple['proto']}/{p}")
    out_chains = []
    for key, c in chains.items():
        if not ((c["hook"] == "input" and c["type"] == "filter") or c["name"] == "DOCKER-USER"):
            continue
        out_chains.append({**c, "rules": [_rule(e) for e in rules.get(key, [])]})
    return {"chains": out_chains, "docker_published": sorted(set(published)),
            "docker": any(c["name"] == "DOCKER-USER" for c in chains.values())}


def _port_in(port: str, specs: Optional[List[str]]) -> bool:
    if specs is None:
        return True
    try:
        p = int(port)
    except ValueError:
        return False
    for s in specs:
        if "-" in s:
            a, b = s.split("-", 1)
            if a.isdigit() and b.isdigit() and int(a) <= p <= int(b):
                return True
        elif s.isdigit() and int(s) == p:
            return True
    return False


def _eval_chain(chain: dict, proto: str, port: str) -> dict:
    allowed, notes = [], []
    label = f"{chain['family']} {chain['table']} {chain['name']}"
    for r in chain["rules"]:
        if r["iif_lo"] or r["ct_established"]:
            continue  # loopback or answers to own connections: not a new connection from the network
        if r["proto"] and r["proto"] != proto:
            continue
        if r["dports"] is not None and not _port_in(port, r["dports"]):
            continue
        if r["unknown"] or not r["verdict"] or r["verdict"].startswith("jump"):
            notes.append(f"{label}: Regel nicht ausgewertet")
            continue
        src = ", ".join(r["saddr"]) if r["saddr"] else None
        if r["verdict"] == "accept":
            if not src:
                return {"state": "open", "allowed": allowed + [{"source": "alle", "rule": label}], "notes": notes}
            allowed.append({"source": src, "rule": label})
        elif r["verdict"] in ("drop", "reject"):
            if not src:
                return {"state": "restricted" if allowed else "blocked", "allowed": allowed,
                        "notes": notes + [f"{label}: übrige Zugriffe gesperrt"]}
            notes.append(f"{label}: gesperrt für {src}")
        elif r["verdict"] == "return":
            break
    policy = (chain.get("policy") or "accept").lower()
    if chain["name"] == "DOCKER-USER" or policy == "accept":
        return {"state": "open", "allowed": allowed, "notes": notes}
    return {"state": "restricted" if allowed else "blocked", "allowed": allowed, "notes": notes}


RANK = {"blocked": 0, "restricted": 1, "unknown": 2, "open": 3}


def evaluate_guest(fw: Optional[dict], proto: str, port: str, docker_port: bool = False) -> dict:
    """{state, allowed, notes}; state none = no rule inside the host restricts this port."""
    if not fw:
        return {"state": "unknown", "allowed": [], "notes": ["nicht geprüft (kein nft oder älterer Scan)"]}
    if docker_port:
        chains = [c for c in fw["chains"] if c["name"] == "DOCKER-USER"]
        note = "von Docker veröffentlicht: Regeln der Eingangs-Kette (auch ufw) wirken hier nicht, nur DOCKER-USER"
    else:
        chains = [c for c in fw["chains"] if c["hook"] == "input"]
        note = None
    results = [_eval_chain(c, proto, port) for c in chains]
    notes = [note] if note else []
    if not results:
        return {"state": "none", "allowed": [], "notes": notes + ["keine Firewall-Regeln im Host"]}
    worst = min(results, key=lambda r: RANK[r["state"]])
    for r in results:
        notes += r["notes"]
    state = worst["state"]
    if state == "open":
        state = "none" if not any(r["allowed"] for r in results) else "open"
        if state == "none":
            notes.append("keine Regel schränkt den Port ein")
    return {"state": state, "allowed": worst["allowed"], "notes": notes}
