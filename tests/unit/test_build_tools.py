"""Compilers / build tools: ask whether still needed; old kernel headers always suggested."""
import json

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from tests.unit.test_views import AUTH, client  # noqa: F401  (fixture)
from vigilance.actions.runner import build_plan
from vigilance.database import crud
from vigilance.discovery.packages import PackageInfo
from vigilance.discovery.removal import orphan_headers, parse_build_output

PVE_OUTPUT = """##BROOT build-essential
##BROOT gcc
##BROOT g++
##BROOT dkms
##BOLD proxmox-headers-6.2
##BOLD proxmox-headers-6.2.16-19-pve
##BDKMS i915-sriov-dkms/6.5: added
##BOSIM proxmox-headers-6.2
##BOSIM proxmox-headers-6.2.16-19-pve
##BSIM dkms
##BSIM build-essential
##BSIM g++
##BSIM gcc
##BSIM cpp
##BSIM g++-14
##BSIM libstdc++-14-dev
##BSIM proxmox-headers-6.2
##BSIM proxmox-headers-6.2.16-19-pve
##BSIM sudo
##BPSIM dkms
##BPSIM build-essential
##BPSIM g++
##BPSIM gcc
##BPSIM proxmox-headers-6.2
##BPSIM proxmox-headers-6.2.16-19-pve
"""


def _pkg(name):
    return PackageInfo(name=name, version="1", manager="dpkg")


def test_orphan_headers():
    pkgs = [_pkg(n) for n in ("proxmox-kernel-7.0.14-30-pve-signed", "proxmox-kernel-7.0.6-2-pve-signed",
                              "proxmox-headers-6.2", "proxmox-headers-6.2.16-19-pve", "pve-headers-6.2",
                              "proxmox-headers-7.0.14-30-pve", "proxmox-headers-7.0", "gcc")]
    assert orphan_headers(pkgs) == ["proxmox-headers-6.2", "proxmox-headers-6.2.16-19-pve", "pve-headers-6.2"]
    assert orphan_headers([_pkg("linux-headers-6.1.0-9-amd64")]) == []  # no kernel at all: nothing to compare


def test_parse_pve():
    info = parse_build_output(PVE_OUTPUT)
    assert info["roots"] == ["build-essential", "gcc", "g++", "dkms"]
    assert info["dkms"] == ["i915-sriov-dkms/6.5: added"]
    assert info["extra"] == ["sudo"] and info["plain_extra"] == [] and info["old_extra"] == []
    assert parse_build_output("") is None


def test_plan_old_headers_always_tools_only_after_no():
    info = parse_build_output(PVE_OUTPUT)
    p = build_plan(info, None, "sudo -n ")
    assert p["command"] == "sudo -n apt-get purge -y proxmox-headers-6.2 proxmox-headers-6.2.16-19-pve"
    assert build_plan(info, "keep")["command"] == p["command"].replace("sudo -n ", "")
    # "no longer needed": autoremove would take sudo along, so sudo is kept (and marked manual) with "sudo+"
    p = build_plan(info, "remove")
    assert p["command"] == ("apt-get purge -y --autoremove build-essential gcc g++ dkms "
                            "proxmox-headers-6.2 proxmox-headers-6.2.16-19-pve sudo+")
    assert "sudo" in p["note"] and not p["skipped"]


def test_plan_autoremove_when_clean_and_skip_when_not():
    clean = {"roots": ["gcc"], "old_headers": [], "extra": [], "plain_extra": [], "old_extra": [], "error": None}
    assert build_plan(clean, "remove")["command"] == "apt-get purge -y --autoremove gcc"
    dirty = {**clean, "extra": ["myapp"], "plain_extra": ["myapp"]}  # myapp depends on gcc: cannot be kept
    p = build_plan(dirty, "remove")
    assert p["command"] is None and "myapp" in p["skipped"][0]["reason"]
    sneaky = {**clean, "extra": ["x; rm -rf /"], "plain_extra": []}
    assert build_plan(sneaky, "remove")["command"] == "apt-get purge -y --autoremove gcc"  # odd names never reach the shell
    assert build_plan({**clean, "error": "E: x"}, "remove")["skipped"][0]["reason"].startswith("Simulation")


@pytest.mark.asyncio
async def test_answer_in_api(client, any_engine):  # noqa: F811
    maker = async_sessionmaker(any_engine, class_=AsyncSession, expire_on_commit=False)
    async with maker() as db:
        node = await crud.get_proxmox_node_by_name(db, "pve") or \
            await crud.create_proxmox_node(db, name="pve", url="x", token_id="t", token_secret="s")
        inv = await crud.upsert_inventory(db, proxmox_node_id=node.id, vmid=133, name="buildbox", type="lxc",
                                          status="running")
        inv.removal_check = json.dumps({"build": parse_build_output(PVE_OUTPUT.replace("##BSIM sudo\n", ""))})
        await db.commit()
        hid = inv.id
    h = (await client.get(f"/api/hosts/{hid}")).json()["build_tools"]
    assert h["decision"] is None and "build-essential" not in (h["suggested_command"] or "")
    r = await client.put(f"/api/hosts/{hid}/build-tools", headers=AUTH, json={"needed": False})
    assert r.status_code == 200
    bt = r.json()["build_tools"]
    assert bt["decision"] == "remove" and bt["suggested_command"].startswith("apt-get purge -y --autoremove build-essential")
    r = await client.put(f"/api/hosts/{hid}/build-tools", headers=AUTH, json={"needed": None})
    assert r.json()["build_tools"]["decision"] is None
    assert (await client.put(f"/api/hosts/{hid}/build-tools", json={"needed": True})).status_code in (401, 403)


@pytest.mark.asyncio
async def test_cleanup_on_the_board(client, any_engine):  # noqa: F811
    maker = async_sessionmaker(any_engine, class_=AsyncSession, expire_on_commit=False)
    async with maker() as db:
        node = await crud.get_proxmox_node_by_name(db, "pve") or \
            await crud.create_proxmox_node(db, name="pve", url="x", token_id="t", token_secret="s")
        a = await crud.upsert_inventory(db, proxmox_node_id=node.id, vmid=134, name="tools", type="lxc", status="running")
        a.removal_check = json.dumps({"build": parse_build_output(PVE_OUTPUT),
                                      "kernel": {"packages": [{"status": "ii", "name": "linux-image-amd64"},
                                                              {"status": "rc", "name": "linux-image-6.1"}]}})
        b = await crud.upsert_inventory(db, proxmox_node_id=node.id, vmid=135, name="clean", type="lxc", status="running")
        b.removal_check = json.dumps({"build": None})
        await db.commit()
        ida, idb = a.id, b.id
    hosts = {h["id"]: h for h in (await client.get("/api/hosts")).json()}
    assert hosts[ida]["cleanup"] == {"old_headers": 2, "kernel": 1, "build_tools": ["build-essential", "gcc", "g++", "dkms"],
                                     "build": "ask"}
    assert hosts[idb]["cleanup"] is None
    await client.put(f"/api/hosts/{ida}/build-tools", headers=AUTH, json={"needed": True})
    assert (await client.get("/api/hosts")).json() and \
        {h["id"]: h for h in (await client.get("/api/hosts")).json()}[ida]["cleanup"]["build"] is None
    await client.put(f"/api/hosts/{ida}/build-tools", headers=AUTH, json={"needed": False})
    assert {h["id"]: h for h in (await client.get("/api/hosts")).json()}[ida]["cleanup"]["build"] == "remove"


@pytest.mark.asyncio
async def test_package_bar(client, any_engine):  # noqa: F811
    """Every package once, by its worst open finding; removable/maybe taken from the finding-free rest."""
    from vigilance.database.models import CVEEntry, DiscoveredTool, VulnerabilityFinding
    maker = async_sessionmaker(any_engine, class_=AsyncSession, expire_on_commit=False)
    async with maker() as db:
        node = await crud.get_proxmox_node_by_name(db, "pve") or \
            await crud.create_proxmox_node(db, name="pve", url="x", token_id="t", token_secret="s")
        inv = await crud.upsert_inventory(db, proxmox_node_id=node.id, vmid=136, name="barhost", type="lxc",
                                          status="running")
        inv.removal_check = json.dumps({"build": parse_build_output(PVE_OUTPUT)})  # 2 old headers, 4 tools: ask
        cves = {}
        for cid, sev in (("CVE-2099-1", "CRITICAL"), ("CVE-2099-2", "HIGH"), ("CVE-2099-3", "LOW"), ("CVE-2099-4", "HIGH")):
            cves[cid] = CVEEntry(cve_id=cid, source="osv", severity=sev)
            db.add(cves[cid])
        await db.flush()
        tools = {}
        for name in [f"p{i}" for i in range(12)]:
            tools[name] = DiscoveredTool(inventory_id=inv.id, source_type="ssh_pkg", tool_name=name, detected_version="1")
            db.add(tools[name])
        await db.flush()

        def finding(tool, cve, fix, status="open", urgency=None):
            db.add(VulnerabilityFinding(discovered_tool_id=tools[tool].id, cve_entry_id=cves[cve].id, status=status,
                                        fix_available=fix, urgency=urgency))
        finding("p0", "CVE-2099-1", True)                    # critical, fixable
        finding("p1", "CVE-2099-1", False)                   # critical, no fix …
        finding("p1", "CVE-2099-2", True)                    # … even though its high one has a fix
        finding("p2", "CVE-2099-3", False)                   # low, no fix
        finding("p3", "CVE-2099-4", False, urgency="unimportant")  # only unimportant
        finding("p4", "CVE-2099-1", True, status="fixed")    # fixed: clean
        finding("p5", "CVE-2099-1", True, status="suppressed")  # exception: clean
        await db.commit()
        hid = inv.id
    h = {x["id"]: x for x in (await client.get("/api/hosts")).json()}[hid]
    assert h["bar"]["total"] == 12
    assert h["bar"]["counts"] == {"CRITICAL_fix": 1, "CRITICAL_nofix": 1, "LOW_nofix": 1, "unimportant": 1,
                                  "removable": 2, "maybe": 4, "clean": 2}


def _run_build_script(tmp_path, installed):
    """Run the build-tools script with stubbed dpkg-query/apt-get; returns the roots it reports."""
    import os
    import subprocess
    from vigilance.discovery.removal import build_script
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True)
    listing = "\\n".join(f"{s}  {n}" for n, s in installed.items())
    stubs = {
        # one package with -f '${db:Status-Abbrev}' "$p", or the versioned-compiler patterns
        "dpkg-query": ('case "$*" in *"gcc-[0-9]*"*) printf "' + listing + '\\n";; *)\n'
                       '  for a; do p=$a; done\n'
                       '  case " ' + " ".join(n for n, s in installed.items() if s == "ii") + ' " in '
                       '*" $p "*) printf "ii ";; *) exit 1;; esac;; esac'),
        "apt-get": "true",
        "dkms": "true",
    }
    for name, body in stubs.items():
        f = bin_dir / name
        f.write_text("#!/bin/sh\n" + body + "\n")
        f.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
    out = subprocess.run(["sh", "-s"], input=build_script([]), capture_output=True, text=True, env=env,
                         timeout=30).stdout
    info = parse_build_output(out)
    return info["roots"] if info else []


def test_build_script_finds_versioned_compilers_without_meta_package(tmp_path):
    # vaultwarden container: gcc-14 / gcc-12 as build dependencies, no "gcc" meta package
    installed = {"gcc-14": "ii", "gcc-14-base": "ii", "gcc-14-x86-64-linux-gnu": "ii", "gcc-12": "ii",
                 "gcc-12-base": "ii", "gcc-11": "rc"}
    assert _run_build_script(tmp_path, installed) == ["gcc-14", "gcc-12"]


def test_build_script_skips_versioned_compiler_covered_by_meta_package(tmp_path):
    installed = {"gcc": "ii", "gcc-14": "ii", "g++-14": "ii", "clang-19": "ii"}
    assert _run_build_script(tmp_path, installed) == ["gcc", "g++-14", "clang-19"]
    assert _run_build_script(tmp_path / "none", {"gcc-14-base": "ii"}) == []
