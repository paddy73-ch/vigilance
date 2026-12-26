from vigilance.actions import runner
from vigilance.discovery.exposure import auto_updates, parse_exposure

BASE = "@uid 0\n@o openssh-server: /usr/sbin/sshd\n"


def test_missing_package():
    e = parse_exposure(BASE + "@unattended missing\n@unattended periodic \n")
    assert auto_updates(e) == {"installed": False, "enabled": False, "vigilance": False}


def test_installed_but_off_and_on():
    off = parse_exposure(BASE + "@unattended installed\n@unattended periodic 0\n")
    assert auto_updates(off) == {"installed": True, "enabled": False, "vigilance": False}
    on = parse_exposure(BASE + "@unattended installed\n@unattended periodic 1\n@unattended vigilance yes\n")
    assert auto_updates(on) == {"installed": True, "enabled": True, "vigilance": True}


def test_unknown_without_root_or_old_scan():
    assert auto_updates(parse_exposure("@uid 1000\n@o x: /usr/bin/x\n")) is None
    assert auto_updates(parse_exposure(BASE)) is None


def test_action_kinds_are_wired():
    for kind in ("autoupdates_on", "autoupdates_off"):
        assert kind in runner.KINDS and kind in runner.HARDEN_KINDS and kind in runner.HARDEN_SCRIPTS
    assert runner.UNDO["autoupdates_on"] == "autoupdates_off"
    assert "unattended-upgrades" in runner.AUTO_UPDATES_ON and "VIGILANCE_AU" in runner.AUTO_UPDATES_ON
