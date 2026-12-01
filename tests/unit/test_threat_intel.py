"""KEV / EPSS parsing, workaround extraction, threat levels and the exposure check."""
from datetime import date

from vigilance.cve.threat import debian_unimportant, extract_workaround, parse_epss, parse_kev, threat_level
from vigilance.discovery.exposure import package_exposure, parse_exposure


def test_parse_kev():
    rows = parse_kev({"catalogVersion": "2026.11.30", "vulnerabilities": [
        {"cveID": "CVE-2024-3094", "dateAdded": "2024-04-01", "dueDate": "2024-04-22",
         "knownRansomwareCampaignUse": "Unknown", "vulnerabilityName": "XZ Utils Backdoor",
         "requiredAction": "Apply mitigations.", "notes": ""},
        {"cveID": "not-a-cve"},
    ]})
    assert rows == [{"cve_id": "CVE-2024-3094", "date_added": date(2024, 4, 1), "due_date": date(2024, 4, 22),
                     "ransomware": "Unknown", "name": "XZ Utils Backdoor", "required_action": "Apply mitigations.",
                     "notes": None}]


def test_parse_epss_keeps_only_wanted():
    text = ("#model_version:v2026.06.15,score_date:2026-11-30T12:00:22Z\n"
            "cve,epss,percentile\nCVE-1999-0001,0.04753,0.92666\nCVE-2024-3094,0.85,0.999\nCVE-2024-1,x,0.1\n")
    day, rows = parse_epss(text, {"CVE-2024-3094", "CVE-2024-1"})
    assert day == date(2026, 11, 30)
    assert rows == [{"cve_id": "CVE-2024-3094", "score": 0.85, "percentile": 0.999, "score_date": date(2026, 11, 30)}]


def test_extract_workaround():
    md = "### Impact\nBad.\n\n### Workarounds\n\nSet `allow_x = false`.\n\n#### Detail\nmore\n\n### References\n- link"
    assert extract_workaround(md) == "Set `allow_x = false`.\n\n#### Detail\nmore"
    assert extract_workaround("## Workarounds\nThere are no known workarounds.\n## Patches\n") is None
    assert extract_workaround("## Mitigation\nRestrict access to the admin port.") == "Restrict access to the admin port."
    assert extract_workaround("No sections at all") is None
    assert extract_workaround(None) is None


def test_threat_levels():
    assert threat_level(kev=True, epss=None, severity="LOW", exposure="running")[0] == "acute"
    assert threat_level(kev=True, epss=None, severity="LOW", exposure="unknown")[0] == "acute"
    assert threat_level(kev=True, epss=None, severity="LOW", exposure="idle")[0] == "high"
    assert threat_level(kev=False, epss=0.3, severity="LOW", exposure="running")[0] == "high"
    assert threat_level(kev=False, epss=0.3, severity="LOW", exposure="idle")[0] == "low"
    assert threat_level(kev=False, epss=None, severity="CRITICAL", exposure="network")[0] == "high"
    assert threat_level(kev=False, epss=None, severity="HIGH", exposure="running")[0] == "medium"
    assert threat_level(kev=False, epss=None, severity="HIGH", exposure="unknown")[0] == "low"
    level, reasons = threat_level(kev=False, epss=0.05, severity="MEDIUM", exposure="local")
    assert level == "medium" and reasons == ["EPSS 5.0 %", "lauscht nur lokal"]


SAMPLE = """@uid 0
@listen 650 tcp 0.0.0.0:22 sshd
@listen 700 tcp 127.0.0.1:5432 postgres
@net 650 /usr/sbin/sshd
@net 650 /usr/lib/x86_64-linux-gnu/libssl.so.3
@net 700 /usr/lib/postgresql/16/bin/postgres
@o openssh-server: /usr/sbin/sshd
@o libssl3:amd64: /usr/lib/x86_64-linux-gnu/libssl.so.3
@o libc6:amd64, libc6:i386: /lib/x86_64-linux-gnu/libc.so.6
@o postgresql-16: /usr/lib/postgresql/16/bin/postgres
"""


def test_parse_exposure():
    e = parse_exposure(SAMPLE)
    assert e["root"] is True
    assert e["running"] == ["libc6", "libssl3", "openssh-server", "postgresql-16"]
    assert [s["port"] for s in e["listening"]["libssl3"]] == ["22"]
    assert package_exposure(e, "openssh-server") == "network"
    assert package_exposure(e, "postgresql-16") == "local"
    assert package_exposure(e, "libc6") == "running"  # usrmerge: /lib path matched without /usr
    assert package_exposure(e, "curl") == "idle"


def test_exposure_unknown_without_root_or_dpkg():
    assert package_exposure(parse_exposure("@uid 1000\n@o curl: /usr/bin/curl\n"), "curl") == "unknown"
    assert parse_exposure("@uid 0\n@nodpkg\n") == {"supported": False}
    assert package_exposure(parse_exposure("@uid 0\n@nodpkg\n"), "curl") == "unknown"
    assert parse_exposure("") is None
    assert package_exposure(None, "curl") == "unknown"


def test_debian_unimportant_keeps_kev_visible():
    assert debian_unimportant("acute", kev=True) == "high"
    assert debian_unimportant("high", kev=True) == "medium"
    assert debian_unimportant("medium", kev=False) == "low"
    assert debian_unimportant("high", kev=False) == "low"


import pytest  # noqa: E402


@pytest.mark.asyncio
async def test_sync_all_runs_kev_and_epss(monkeypatch, db_session):
    from sqlalchemy import select
    from vigilance.cve import sync as sync_mod, threat
    from vigilance.database import crud
    from vigilance.database.models import EpssScore, KevEntry
    db = db_session
    node = await crud.create_proxmox_node(db, name="pve", url="x", token_id="t", token_secret="s")
    inv = await crud.upsert_inventory(db, proxmox_node_id=node.id, vmid=110, name="dev", type="lxc", status="running")
    await crud.upsert_discovered_tool(db, inventory_id=inv.id, source_type="ssh_pkg", tool_name="curl",
                                      detected_version="1", package_manager="dpkg")
    await crud.upsert_cve_entry(db, cve_id="DEBIAN-CVE-2026-1001", source="osv", upstream_ids="CVE-2026-1001")
    await db.commit()
    calls = []

    async def kev(db):
        calls.append("kev")
        db.add(KevEntry(cve_id="CVE-2026-1001"))
        return 1

    async def epss(db):
        calls.append("epss")
        assert await threat.known_cves(db) == {"CVE-2026-1001"}
        db.add(EpssScore(cve_id="CVE-2026-1001", score=0.5, percentile=0.9))
        return 1, date(2026, 11, 30)

    monkeypatch.setattr(threat, "sync_kev", kev)
    monkeypatch.setattr(threat, "sync_epss", epss)
    monkeypatch.setattr(sync_mod, "_source_enabled", lambda s: s in ("kev", "epss"))
    res = await sync_mod.CVESyncOrchestrator(db).sync_all()
    assert res["kev"]["status"] == "success" and res["epss"]["status"] == "success"
    assert (await crud.get_sync_status(db, "epss")).error_message == "Werte vom 30.11.2026"
    assert (await db.execute(select(EpssScore.score))).scalar_one() == 0.5
    # EPSS is published daily: a second run within 12 hours skips it, KEV runs again
    res = await sync_mod.CVESyncOrchestrator(db).sync_all()
    assert res["epss"]["status"] == "skipped" and calls == ["kev", "epss", "kev"]


def test_exposure_script_uses_sudo_copy_only_without_root():
    from vigilance.discovery.exposure import CHECK_FILE, SCRIPT, SUDO_PREFIX
    assert SCRIPT.startswith(SUDO_PREFIX) and SCRIPT.endswith(CHECK_FILE.read_text())
    assert 'sudo -n /usr/local/sbin/vigilance-exposure' in SUDO_PREFIX and '!= 0' in SUDO_PREFIX
    assert CHECK_FILE.read_text().startswith("#!/bin/sh\n")
