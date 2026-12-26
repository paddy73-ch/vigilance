from datetime import datetime, timedelta
from types import SimpleNamespace as N

from vigilance.core import health_watch as hw

NOW = datetime(2026, 12, 26, 12, 0)


def run(status, hours_ago, typ="full", err=None):
    t = NOW - timedelta(hours=hours_ago)
    return N(scan_type=typ, status=status, completed_at=t if status == "completed" else None, error_message=err)


def test_fresh_install_is_quiet():
    assert hw.find_problems([], [], lambda s: True, NOW) == {}


def test_recent_scan_is_fine_and_old_one_is_reported():
    assert hw.find_problems([run("completed", 5)], [], lambda s: True, NOW) == {}
    p = hw.find_problems([run("failed", 1, err="boom"), run("completed", 40)], [], lambda s: True, NOW)
    assert "scan" in p and "boom" in p["scan"]


def test_cve_sync_runs_do_not_count_as_scans():
    p = hw.find_problems([run("completed", 1, typ="cve_sync"), run("completed", 50)], [], lambda s: True, NOW)
    assert "scan" in p


def test_failing_source_only_when_enabled():
    s = N(source="osv", status="error", last_sync_at=NOW, last_success_at=NOW - timedelta(days=5), error_message="x")
    assert "source:osv" in hw.find_problems([run("completed", 1)], [s], lambda src: True, NOW)
    assert hw.find_problems([run("completed", 1)], [s], lambda src: False, NOW) == {}


def test_due_repeats_once_a_day_and_forgets_solved():
    hw._last_sent.clear()
    assert hw.due({"scan": "a"}, NOW) == ["a"]
    assert hw.due({"scan": "a"}, NOW + timedelta(hours=2)) == []
    assert hw.due({"scan": "a"}, NOW + timedelta(hours=25)) == ["a"]
    assert hw.due({}, NOW + timedelta(hours=26)) == []
    assert hw.due({"scan": "a"}, NOW + timedelta(hours=27)) == ["a"]
