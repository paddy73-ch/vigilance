"""Internet reachability from router forwards and Zoraxy routes."""
import json

from vigilance.cve.internet import access_of, build, load_forwards, parse_ports
from vigilance.cve.threat import threat_level

HOSTS = [{"id": 1, "name": "entry-stack", "ip": "192.168.192.101"}, {"id": 2, "name": "pve", "ip": "192.168.192.49"},
         {"id": 3, "name": "wireguard", "ip": "192.168.192.102"}, {"id": 4, "name": "vigilance", "ip": "192.168.192.123"}]
FORWARDS = load_forwards(json.dumps([
    {"name": "wgasus", "proto": "UDP", "ports": "51821", "target": "192.168.192.1"},
    {"name": "wg_102", "proto": "UDP", "ports": "51822", "target": "192.168.192.102"},
    {"name": "zoraxy", "proto": "TCP", "ports": "80,443", "target": "192.168.192.101"},
    {"name": "kaputt", "proto": "TCP", "ports": "abc", "target": "1.2.3.4"},
]))
FILTERS = {
    "default": {"name": "Default", "wl": True, "wl_cc": ["ch", "de"], "wl_ip": ["10.0.0.1/24", "192.168.192.0/24"],
                "bl": True, "bl_cc": ["cn"], "bl_ip": []},
    "lan": {"name": "LAN only", "wl": True, "wl_cc": [], "wl_ip": ["10.6.0.0/24", "192.168.192.0/24"], "bl": False},
    "mcp": {"name": "Claude MCP only", "wl": True, "wl_cc": [], "wl_ip": ["160.79.104.0/21", "192.168.192.0/24"], "bl": False},
}
ZORAXY = {"filters": FILTERS, "routes": [
    {"domain": "pve2.example.ch", "disabled": False, "filter": "default", "origins": ["192.168.192.49:8006"], "auth": 0},
    {"domain": "vigilance.example.ch", "disabled": False, "filter": "lan", "origins": ["192.168.192.123:8000"], "auth": 0},
    {"domain": "auth.example.ch", "disabled": False, "filter": "default", "origins": ["authelia:9091"], "auth": 0},
    {"domain": "old.example.ch", "disabled": True, "filter": "default", "origins": ["192.168.192.49:8006"], "auth": 0},
]}


def test_forwards_and_ports():
    assert len(FORWARDS) == 3
    assert parse_ports("80,443 60000-61000") == [(80, 80), (443, 443), (60000, 61000)]


def test_access_classes():
    assert access_of(FILTERS["lan"])["kind"] == "lan"
    assert access_of(FILTERS["mcp"])["kind"] == "ips" and "160.79.104.0/21" in access_of(FILTERS["mcp"])["text"]
    acc = access_of(FILTERS["default"])
    assert acc["kind"] == "countries" and acc["text"].startswith("nur aus CH, DE")


def test_build_maps_routes_to_hosts():
    net = build(HOSTS, FORWARDS, HOSTS[0], ZORAXY)
    assert net["zoraxy_public"] is True
    pve = net["by_port"][(2, "tcp", 8006)]
    assert pve[0]["via"] == "Zoraxy" and pve[0]["internet"] and pve[0]["label"] == "pve2.example.ch"
    assert net["by_port"][(4, "tcp", 8000)][0]["internet"] is False  # LAN only
    assert net["by_port"][(3, "udp", 51822)][0]["label"] == "wg_102"
    assert net["by_port"][(1, "tcp", 443)][0]["via"] == "Weiterleitung"
    auth = [e for e in net["entries"] if e["label"] == "auth.example.ch"][0]
    assert auth["host_name"] == "entry-stack" and auth["ports"] is None  # container name on the Zoraxy host
    assert not any(e["label"] == "old.example.ch" for e in net["entries"])
    router = [e for e in net["entries"] if e["label"] == "wgasus"][0]
    assert router["host_id"] is None and router["host_name"] == "192.168.192.1"


def test_zoraxy_not_forwarded_is_not_internet():
    fw = [f for f in FORWARDS if f["name"] != "zoraxy"]
    net = build(HOSTS, fw, HOSTS[0], ZORAXY)
    assert net["zoraxy_public"] is False and not net["by_port"][(2, "tcp", 8006)][0]["internet"]


def test_internet_raises_level():
    assert threat_level(kev=False, epss=None, severity="HIGH", exposure="internet")[0] == "high"
    assert threat_level(kev=False, epss=None, severity="HIGH", exposure="network")[0] == "medium"
    assert threat_level(kev=False, epss=0.02, severity="LOW", exposure="internet")[0] == "high"
    assert "aus dem Internet erreichbar" in threat_level(kev=False, epss=None, severity="LOW", exposure="internet")[1]
