"""Proxmox firewall evaluation for listening ports."""
from vigilance.api.routes.threats import address_scope
from vigilance.discovery.firewall import _nic_firewall, evaluate

CLUSTER_ON = {"readable": True, "enable": True}

GUEST_111 = {  # policy ACCEPT, port only via Zoraxy, then explicit drop
    "kind": "guest", "enable": True, "policy_in": "ACCEPT", "nic_firewall": True, "cluster": CLUSTER_ON,
    "rules": [
        {"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "8000", "source": "192.168.192.101",
         "iface": "net0", "comment": "Paperless nur via Zoraxy (LXC 101)", "enable": 1},
        {"type": "in", "action": "DROP", "proto": "tcp", "dport": "8000", "iface": "net0", "enable": 1},
    ]}

GUEST_105 = {
    "kind": "guest", "enable": True, "policy_in": "DROP", "nic_firewall": True, "cluster": CLUSTER_ON,
    "rules": [
        {"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "22", "source": "192.168.192.0/24", "enable": 1},
        {"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "3001,3443", "source": "192.168.192.0/24", "enable": 1},
        {"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "9999", "source": "10.0.0.0/8", "enable": 0},
    ]}


def test_restricted_then_dropped():
    r = evaluate(GUEST_111, "tcp", "8000")
    assert r["state"] == "restricted" and [a["source"] for a in r["allowed"]] == ["192.168.192.101"]
    assert evaluate(GUEST_111, "tcp", "9000")["state"] == "open"  # policy ACCEPT, no rule


def test_policy_drop_port_list_and_disabled_rules():
    assert evaluate(GUEST_105, "tcp", "3443")["state"] == "restricted"
    assert evaluate(GUEST_105, "tcp", "9999")["state"] == "blocked"  # rule disabled -> policy DROP
    assert evaluate(GUEST_105, "udp", "3001")["state"] == "blocked"


def test_firewall_off_or_unknown():
    assert evaluate({**GUEST_105, "enable": False}, "tcp", "22")["state"] == "none"
    assert evaluate({**GUEST_105, "nic_firewall": False}, "tcp", "22")["state"] == "none"
    assert evaluate({**GUEST_105, "cluster": {"readable": True, "enable": False}}, "tcp", "22")["state"] == "none"
    assert evaluate(None, "tcp", "22")["state"] == "unknown"
    node = {"kind": "node", "error": "Firewall des Proxmox-Hosts nicht lesbar (Token braucht Sys.Audit)"}
    assert evaluate(node, "tcp", "8006") == {"state": "unknown", "allowed": [], "notes": [node["error"]]}
    r = evaluate({**GUEST_105, "cluster": {"readable": False}}, "tcp", "22")
    assert r["state"] == "restricted" and "nicht lesbar" in r["notes"][0]


def test_node_macros_and_management_ports():
    node = {"kind": "node", "enable": True, "policy_in": "DROP", "cluster": CLUSTER_ON, "rules": [
        {"type": "in", "action": "SSH(ACCEPT)", "macro": "SSH", "source": "10.6.0.0/24", "enable": 1},
        {"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "8006", "source": "10.6.0.0/24", "enable": 1},
        {"type": "in", "action": "ACCEPT", "macro": "Exotic", "enable": 1},
    ]}
    r = evaluate(node, "tcp", "8006")
    assert r["state"] == "restricted"
    assert [a["source"] for a in r["allowed"]] == ["10.6.0.0/24", "Management-Hosts"]
    assert any("unbekanntem Makro" in n for n in r["notes"])
    assert evaluate(node, "tcp", "22")["allowed"][0]["source"] == "10.6.0.0/24"
    assert evaluate(node, "tcp", "111")["state"] == "blocked"


def test_nic_flag_and_address_scope():
    assert _nic_firewall({"net0": "name=eth0,bridge=vmbr0,firewall=1,ip=dhcp"}) is True
    assert _nic_firewall({"net0": "name=eth0,bridge=vmbr0"}) is False
    assert _nic_firewall({"hostname": "x"}) is None
    assert address_scope("0.0.0.0:22")["text"] == "alle IPv4-Adressen"
    assert address_scope("[::]:22")["kind"] == "any"
    assert address_scope("*:53")["text"] == "alle Adressen"
    assert address_scope("192.168.192.49:8006") == {"address": "192.168.192.49", "text": "nur 192.168.192.49", "kind": "ip"}
    assert address_scope("127.0.0.1:25")["kind"] == "loopback"
    assert address_scope("0.0.0.0%eth0:68")["text"] == "alle IPv4-Adressen über eth0"
