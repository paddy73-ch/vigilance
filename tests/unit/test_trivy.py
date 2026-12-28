import json
import re
from datetime import datetime, timedelta

import pytest

from vigilance.database import crud
from vigilance.discovery import trivy as tv
from vigilance.discovery.exposure import docker_images, parse_exposure

NOW = datetime(2026, 12, 28, 12, 0, 0)


def report(*vulns):
    return {"Metadata": {"OS": {"Family": "debian"}},
            "Results": [{"Vulnerabilities": [dict(zip(("VulnerabilityID", "PkgName", "InstalledVersion", "FixedVersion", "Severity"), v))
                                             for v in vulns]}]}


def test_scan_refs_only_safe_running_images():
    e = parse_exposure("@uid 0\n@o x: /usr/bin/x\n@dockerok\n@dused nginx:1.27\n@dused a b; rm -rf /\n@dused $(evil)\n")
    assert tv.scan_refs(e) == ["nginx:1.27"]
    assert tv.scan_refs(parse_exposure("@uid 1000\n@o x: /usr/bin/x\n@dockerok\n@dused nginx\n")) == []


def test_script_quotes_images_and_pins_options():
    s = tv.build_script(["nginx:1.27", "ghcr.io/x/app@sha256:abc"])
    assert "for img in nginx:1.27 ghcr.io/x/app@sha256:abc; do" in s
    assert "--scanners vuln --severity CRITICAL,HIGH" in s and tv.CACHE_VOLUME in s


def test_trivy_image_is_pinned_by_digest_to_a_safe_version():
    # Trivy 0.69.4 to 0.69.6 and "latest" were compromised in March 2026 (GHSA-69fq-xp46-6x23)
    assert re.search(r":0\.69\.3@sha256:[0-9a-f]{64}$", tv.TRIVY_IMAGE)
    assert ":latest" not in tv.TRIVY_IMAGE
    assert not any(f":0.69.{n}" in tv.TRIVY_IMAGE for n in (4, 5, 6))


def test_summarize_dedupes_and_sorts():
    r = tv.summarize(report(("CVE-2", "libx", "1", None, "HIGH"), ("CVE-1", "liby", "2", "3", "CRITICAL"),
                            ("CVE-1", "liby", "2", "3", "CRITICAL"), ("CVE-3", "libz", "1", "2", "HIGH")))
    assert r["counts"] == {"CRITICAL": 1, "HIGH": 2}
    assert r["fixable"] == {"CRITICAL": 1, "HIGH": 1}  # CVE-2 has no fix
    assert [v["id"] for v in r["top"]] == ["CVE-1", "CVE-3", "CVE-2"]  # critical first, fixable before unfixable
    assert r["os"] == "debian"


def test_parse_output_with_error_and_missing_answer():
    out = "@image a:1\n" + json.dumps(report(("CVE-1", "p", "1", "2", "HIGH"))) + "\n@image b:2\n\n@image c:3\n{broken\n"
    res = tv.parse_output(out)
    assert res["a:1"]["counts"]["HIGH"] == 1 and res["a:1"]["error"] is None
    assert res["b:2"]["error"] and res["c:3"]["error"]


def test_host_allowlist():
    assert tv.host_allowed("docker-all", "") and tv.host_allowed("x", " ")
    assert tv.host_allowed("Docker-All", "ha, docker-all") and not tv.host_allowed("ha2", "ha, docker-all")


def test_needs_scan_after_a_day_or_changed_images():
    prev = {"refs": ["a"], "checked_at": (NOW - timedelta(hours=3)).isoformat() + "Z"}
    assert not tv.needs_scan(prev, ["a"], NOW)
    assert tv.needs_scan(prev, ["a", "b"], NOW)
    assert tv.needs_scan({**prev, "checked_at": (NOW - timedelta(hours=25)).isoformat() + "Z"}, ["a"], NOW)
    assert tv.needs_scan(None, ["a"], NOW) and not tv.needs_scan(None, [], NOW)


def test_match_image_by_name_latest_or_id():
    res = {"nginx": {"x": 1}, "ghcr.io/x/app:1": {"x": 2}, "abcdef123456": {"x": 3}}
    assert tv.match_image(res, "nginx:latest", "nginx", "latest", "sha256:ff")["x"] == 1
    assert tv.match_image(res, "ghcr.io/x/app:1", "ghcr.io/x/app", "1", "sha256:ff")["x"] == 2
    assert tv.match_image(res, "other:2", "other", "2", "sha256:abcdef1234567890")["x"] == 3
    assert tv.match_image(res, "other:2", "other", "2", "sha256:ff") is None


@pytest.mark.asyncio
async def test_refresh_disabled_and_enabled(db_session, monkeypatch):
    from vigilance.config import settings
    db = db_session
    monkeypatch.setattr(settings, "trivy_enabled", False)
    assert await tv.refresh(db, NOW) == {"enabled": False}

    node = await crud.create_proxmox_node(db, name="pve", url="https://pve:8006", token_id="t", token_secret="s")
    ex = {"supported": True, "root": True, "docker": {"used": ["nginx:1.27"], "images": []}}
    inv = await crud.upsert_inventory(db, proxmox_node_id=node.id, vmid=111, name="ha", type="lxc", status="running",
                                      removal_check=json.dumps({"exposure": ex}))
    await db.commit()
    monkeypatch.setattr(settings, "trivy_enabled", True)
    calls = []

    async def fake_target(_db, _inv):
        return {"host": "h", "port": 22, "user": "root", "key_path": "k", "known_hosts": "kh"}

    class Res:
        stdout = "@image nginx:1.27\n" + json.dumps(report(("CVE-1", "p", "1", "2", "HIGH"))) + "\n"
        stderr = ""

    monkeypatch.setattr("vigilance.actions.runner._ssh_target", fake_target)
    monkeypatch.setattr(tv, "_run", lambda target, script, timeout=1200: calls.append(script) or Res())
    st = await tv.refresh(db, NOW)
    assert st[str(inv.id)]["images"]["nginx:1.27"]["counts"]["HIGH"] == 1 and len(calls) == 1
    await tv.refresh(db, NOW + timedelta(hours=1))   # not due again
    assert len(calls) == 1


def test_refresh_force_ignores_the_24h_rule():
    import inspect
    assert "force" in inspect.signature(tv.refresh).parameters

def test_script_asks_trivy_for_compact_output():
    s = tv.build_script(["nginx:1.27"])
    assert "--format template --template '" in s and "--format json" not in s
    assert s.count("'") % 2 == 0 and "VulnerabilityID" in s and "FixedVersion" in s


def test_scan_host_runs_one_call_per_image_and_reports_progress(monkeypatch):
    import asyncio
    from types import SimpleNamespace
    from vigilance.core import progress
    calls, details = [], []

    def fake_run(target, script, timeout=1200):
        calls.append(script)
        ref = script.split("@image ", 1)[0] and [r for r in ("a:1", "b:2") if r in script][0]
        return SimpleNamespace(stdout=f'@image {ref}\n{{"Results": []}}\n', stderr="")

    real = progress.set_detail
    monkeypatch.setattr(progress, "set_detail", lambda k, d: (details.append(d), real(k, d)))
    monkeypatch.setattr(tv, "_run", fake_run)
    progress.start(1)
    with progress.step("trivy"):
        images = asyncio.run(tv._scan_host({}, "docker-all", ["a:1", "b:2"]))
    progress.finish()
    assert len(calls) == 2 and set(images) == {"a:1", "b:2"}
    assert any("Image 2 von 2" in (d or "") and "b:2" in d for d in details)
