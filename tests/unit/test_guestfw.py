"""Firewall inside a host (nftables JSON) and Docker-published ports."""
from vigilance.discovery.guestfw import evaluate_guest, reduce_ruleset


def _chain(table, name, hook=None, policy=None, family="inet"):
    c = {"family": family, "table": table, "name": name}
    if hook:
        c.update(type="filter", hook=hook, prio=0, policy=policy)
    return {"chain": c}


def _rule(table, chain, expr, family="inet"):
    return {"rule": {"family": family, "table": table, "chain": chain, "expr": expr}}


def dport(proto, v):
    return {"match": {"op": "==", "left": {"payload": {"protocol": proto, "field": "dport"}}, "right": v}}


def saddr(addr, plen):
    return {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                      "right": {"prefix": {"addr": addr, "len": plen}}}}


EMPTY = {"nftables": [{"metainfo": {}}, {"table": {"family": "inet", "name": "filter"}},
                      _chain("filter", "input", "input", "accept"), _chain("filter", "forward", "forward", "accept")]}

UFW_LIKE = {"nftables": [
    _chain("filter", "input", "input", "drop"),
    _rule("filter", "input", [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lo"}}, {"accept": None}]),
    _rule("filter", "input", [{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}}, {"accept": None}]),
    _rule("filter", "input", [dport("tcp", 22), saddr("192.168.192.0", 24), {"counter": None}, {"accept": None}]),
    _rule("filter", "input", [dport("tcp", {"set": [80, 443]}), {"accept": None}]),
    _rule("filter", "input", [dport("tcp", 9000), {"jump": {"target": "custom"}}]),
]}

DOCKER = {"nftables": [
    _chain("filter", "INPUT", "input", "accept", family="ip"),
    _chain("filter", "DOCKER-USER", family="ip"),
    _rule("filter", "DOCKER-USER", [{"counter": None}, {"return": None}], family="ip"),
    {"chain": {"family": "ip", "table": "nat", "name": "DOCKER"}},
    _rule("nat", "DOCKER", [{"match": {"op": "!=", "left": {"meta": {"key": "iifname"}}, "right": "br-1"}},
                            dport("tcp", 8000), {"counter": None},
                            {"dnat": {"addr": "172.19.0.3", "port": 8000}}], family="ip"),
    _rule("nat", "DOCKER", [dport("tcp", 9443), {"xt": {"type": "target", "name": "DNAT"}}], family="ip"),
    _chain("proxmox-firewall", "input", "input", "drop"),
]}


def test_no_rules_means_none():
    fw = reduce_ruleset(EMPTY)
    assert evaluate_guest(fw, "tcp", "22")["state"] == "none"


def test_ufw_like_rules():
    fw = reduce_ruleset(UFW_LIKE)
    r = evaluate_guest(fw, "tcp", "22")
    assert r["state"] == "restricted" and r["allowed"][0]["source"] == "192.168.192.0/24"
    assert evaluate_guest(fw, "tcp", "443")["state"] == "open"
    assert evaluate_guest(fw, "tcp", "3306")["state"] == "blocked"
    r = evaluate_guest(fw, "tcp", "9000")
    assert r["state"] == "blocked" and any("nicht ausgewertet" in n for n in r["notes"])


def test_docker_published_port():
    fw = reduce_ruleset(DOCKER)
    assert fw["docker_published"] == ["tcp/8000", "tcp/9443"] and fw["docker"]
    assert all(c["table"] != "proxmox-firewall" for c in fw["chains"])
    r = evaluate_guest(fw, "tcp", "8000", docker_port=True)
    assert r["state"] == "none" and "DOCKER-USER" in r["notes"][0]


def test_combined_layers():
    from vigilance.api.routes.threats import combine
    pve = {"state": "restricted", "allowed": [{"source": "192.168.192.101", "rule": "x"}], "notes": []}
    guest = {"state": "none", "allowed": [], "notes": ["keine Regel schränkt den Port ein"]}
    c = combine(pve, guest)
    assert c["state"] == "restricted" and c["by"] == ["Proxmox"]
    assert combine({"state": "unknown", "allowed": [], "notes": []}, guest)["state"] == "unknown"
    assert combine({"state": "none", "allowed": [], "notes": []}, guest)["state"] == "none"
    assert evaluate_guest(None, "tcp", "1")["state"] == "unknown"
