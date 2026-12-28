import json

from vigilance.discovery.exposure import attach_trivy
from vigilance.discovery.trivy import command, parse_report

REPORT = json.dumps({"Metadata": {"OS": {"Family": "debian", "Name": "12.5"}}, "Results": [
    {"Vulnerabilities": [
        {"VulnerabilityID": "CVE-1", "PkgName": "libx", "Severity": "HIGH", "InstalledVersion": "1", "FixedVersion": "2"},
        {"VulnerabilityID": "CVE-2", "PkgName": "liby", "Severity": "CRITICAL", "InstalledVersion": "1"},
        {"VulnerabilityID": "CVE-1", "PkgName": "libx", "Severity": "HIGH"},
        {"VulnerabilityID": "CVE-3", "PkgName": "libz", "Severity": "weird"}]},
    {"Vulnerabilities": None}]})


def test_parse_report():
    r = parse_report(REPORT)
    assert r["counts"]["CRITICAL"] == 1 and r["counts"]["HIGH"] == 1 and r["counts"]["UNKNOWN"] == 1
    assert r["total"] == 3 and r["fixable"] == 1  # duplicate CVE-1/libx counted once
    assert r["top"][0]["id"] == "CVE-2"
    assert parse_report("not json") is None


def test_command_quotes_image_reference():
    cmd = command("ghcr.io/aquasecurity/trivy:0.65.0", "nginx:latest")
    assert "docker.sock" in cmd and cmd.endswith("nginx:latest") and cmd.startswith("timeout 600 docker run")
    assert "'" in command("t", "a b;rm -rf /")  # never passed through unquoted


def test_attach_trivy_matches_latest_and_counts():
    rows = {"images": [{"name": "nginx:latest"}, {"name": "app:1"}, {"name": "other:2"}]}
    t = {"scanned_at": 5, "images": {"nginx": parse_report(REPORT), "app:1": {"error": "x"}}}
    out = attach_trivy(rows, t)
    assert out["trivy"] == {"scanned_at": 5, "critical": 1, "high": 1, "errors": 1, "skipped": 0}
    assert "trivy" in out["images"][0] and "trivy" not in out["images"][2]
    assert attach_trivy({"images": []}, None) == {"images": []}


def test_unmatched_report_and_skipped_are_not_hidden():
    rows = {"images": [{"name": "app:1"}]}
    t = {"scanned_at": 5, "images": {"other/img:2": parse_report(REPORT)}, "skipped": ["abc123def456"]}
    out = attach_trivy(rows, t)
    assert out["trivy"]["critical"] == 1 and out["trivy"]["skipped"] == 1
    assert [r["name"] for r in out["images"]] == ["app:1", "other/img:2"] and out["images"][1]["trivy"]


def test_transport_failure_stops_the_host(monkeypatch):
    from vigilance.discovery import trivy
    from vigilance.discovery.ssh import CommandResult
    calls = []

    class Client:
        def run_command(self, cmd, timeout=None):
            calls.append(cmd)
            return CommandResult("h", cmd, "", "Command timed out after 615s", -1, False)

    class Pool:
        def get_client(self, *a, **k):
            return Client()
    monkeypatch.setattr(trivy, "get_ssh_pool", lambda: Pool())
    out = trivy._run("h", 22, "root", "k", "kh", "t", ["a:1", "b:2", "c:3"])
    assert len(calls) == 1  # first image timed out, the others are not tried
    assert all("error" in v for v in out["images"].values())
    assert "Zeitbudget" in out["images"]["b:2"]["error"]
