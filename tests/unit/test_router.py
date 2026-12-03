"""Router (Asuswrt): parsing, firmware version, NVD version matching."""
from vigilance.discovery.router import affected, firmware_version, parse

SAMPLE = """@nv productid=RT-AX88U
@nv firmver=3.0.0.4
@nv buildno=388
@nv extendno=24386-ge5aa6f3
@nv fw_enable_x=0
@nv upnp_enable=1
@nv upnp_secure=1
@nv misc_http_x=0
@nv sshd_enable=2
@nv sshd_pass=1
@nv wgs_enable=1
@nv wgs_port=51821
@nv wan0_ipaddr=203.0.113.44
@input_policy ACCEPT
@input_rules 0
@nat -N VSERVER
@nat -A VSERVER -p udp -m udp --dport 51822 -j DNAT --to-destination 192.168.192.102
@nat -A VSERVER -p tcp -m tcp --dport 443 -j DNAT --to-destination 192.168.192.101
@nat -A VSERVER -j VUPNP
@ns Active Internet connections (only servers)
@ns Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
@ns tcp        0      0 0.0.0.0:7788            0.0.0.0:*               LISTEN      1350/cfg_server
@ns tcp        0      0 192.168.192.1:80        0.0.0.0:*               LISTEN      3580/httpd
@ns tcp        0      0 203.0.113.44:53         0.0.0.0:*               LISTEN      2871/dnsmasq
@ns udp        0      0 0.0.0.0:5353            0.0.0.0:*                           1154/avahi-daemon: r
@ns udp        0      0 :::51821                :::*                                -
"""


def test_parse_router():
    r = parse(SAMPLE)
    assert r["model"] == "RT-AX88U" and r["firmware"] == "3.0.0.4.388.24386"
    assert r["firmware_raw"] == "3.0.0.4_388_24386-ge5aa6f3"
    assert r["firewall"] == {"enabled": False, "input_policy": "ACCEPT", "input_rules": 0}
    assert r["ssh"] == {"mode": "2", "password": True} and r["upnp"]["mappings"] == []
    assert r["forwards"] == [{"proto": "udp", "port": "51822", "target": "192.168.192.102"},
                             {"proto": "tcp", "port": "443", "target": "192.168.192.101"}]
    exposed = {(x["proto"], x["port"], x["process"]) for x in r["exposed"]}
    assert ("tcp", "7788", "cfg_server") in exposed and ("tcp", "53", "dnsmasq") in exposed
    assert ("udp", "5353", "avahi-daemon") in exposed and ("udp", "51821", "-") in exposed
    assert not any(x["port"] == "80" for x in r["exposed"])  # web UI only on the LAN address


def test_firewall_on_hides_nothing_but_marks_not_exposed():
    r = parse(SAMPLE.replace("fw_enable_x=0", "fw_enable_x=1").replace("@input_policy ACCEPT", "@input_policy DROP"))
    assert r["firewall"]["enabled"] and r["exposed"] == [] and r["wan_services"]


def test_version_matching():
    v = "3.0.0.4.388.24386"
    assert affected(v, {"criteria": "cpe:2.3:o:asus:rt-ax88u_firmware:*:*:*:*:*:*:*:*", "versionEndExcluding": "3.0.0.4.388.23748"}) is False
    assert affected(v, {"criteria": "cpe:2.3:o:asus:rt-ax88u_firmware:*:*:*:*:*:*:*:*", "versionEndExcluding": "3.0.0.4.388.24400"}) is True
    assert affected(v, {"criteria": "cpe:2.3:o:asus:rt-ax88u_firmware:3.0.0.4.386.46061:*:*:*:*:*:*:*"}) is False
    assert affected(v, {"criteria": "cpe:2.3:o:asus:rt-ax88u_firmware:*:*:*:*:*:*:*:*"}) is None
    beta = {"criteria": "cpe:2.3:o:asus:rt-ax88u_firmware:*:*:*:*:*:*:*:*", "versionEndExcluding": "9.0.0.4.386.41994"}
    assert affected(v, beta) is False  # other firmware line (beta), not "every older version"
    assert firmware_version({"firmver": "3.0.0.4", "buildno": "388", "extendno": ""}) == "3.0.0.4.388"
    assert parse("@nonvram\n") == {"supported": False}


ASUS_RULES = """@rule -A INPUT -p icmp -m icmp --icmp-type 8 -j INPUT_PING
@rule -A INPUT -p udp -m multiport --dports 500,4500 -j ACCEPT
@rule -A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
@rule -A INPUT ! -i br0 -j PTCSRVWAN
@rule -A INPUT ! -i lo -p tcp -m tcp --dport 5152 -j DROP
@rule -A INPUT -i br0 -m state --state NEW -j ACCEPT
@rule -A INPUT -p udp -m udp --sport 67 --dport 68 -j ACCEPT
@rule -A INPUT -j WGSI
@rule -A INPUT -j DROP
@rule -A WGSI -p udp -m udp --dport 51821 -j ACCEPT
@rule -A WGSI -i wgs1 -j ACCEPT
"""


def test_asus_final_drop():
    on = SAMPLE.replace("fw_enable_x=0", "fw_enable_x=1") + ASUS_RULES + "@ns udp 0 0 0.0.0.0:500 0.0.0.0:* 1230/charon\n"
    r = parse(on)
    exposed = {(x["proto"], x["port"]) for x in r["exposed"]}
    assert exposed == {("udp", "51821"), ("udp", "500")}  # IKE and WireGuard; not dnsmasq, cfg_server ...
    # firewall switched off: no final DROP -> everything on all/WAN addresses counts
    assert len(parse(SAMPLE)["exposed"]) == 4


def test_upnp_per_wan_and_dedupe():
    r = parse(SAMPLE + "@nv wan0_upnp_enable=0\n@upnpd 0\n@ns udp 0 0 0.0.0.0:51821 0.0.0.0:* -\n")
    assert r["upnp"]["enabled"] is False  # global upnp_enable=1 is a leftover
    assert [x["port"] for x in r["exposed"]].count("51821") == 1  # IPv4 and IPv6 listed once
    assert parse(SAMPLE.replace("upnp_enable=1", "upnp_enable=0") + "@upnpd 1\n")["upnp"]["enabled"] is True


def test_open_from_internet_lists_forwards_and_router_services():
    from vigilance.discovery.router import open_from_internet
    state = {"supported": True, "wireguard": {"enabled": True, "port": "51821"},
             "exposed": [{"proto": "udp", "port": "51821", "process": "-", "address": "0.0.0.0"}],
             "forwards": [{"proto": "udp", "port": "51821", "target": "192.168.192.1"},
                          {"proto": "udp", "port": "51822", "target": "192.168.192.102"},
                          {"proto": "tcp", "port": "80", "target": "192.168.192.101"},
                          {"proto": "tcp", "port": "443", "target": "192.168.192.101:443"}]}
    names = {"192.168.192.101": "entry-stack", "192.168.192.102": "wireguard"}
    got = [(o["proto"], o["port"], o["target"], o["name"]) for o in open_from_internet(state, "192.168.192.1", names)]
    assert got == [("tcp", "80", "192.168.192.101", "entry-stack"), ("tcp", "443", "192.168.192.101", "entry-stack"),
                   ("udp", "51821", "Router", "WireGuard-Server des Routers"), ("udp", "51822", "192.168.192.102", "wireguard")]
