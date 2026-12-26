from vigilance.discovery.exposure import parse_exposure, restart_needed

BASE = "@uid 0\n@o openssh-server: /usr/sbin/sshd\n"


def test_reboot_required_and_kernel():
    e = parse_exposure(BASE + "@reboot yes\n@rebootpkg linux-image-6.1\n@kernel 6.1.0-1 6.1.0-2\n")
    r = restart_needed(e, "qemu")
    assert r["reboot"] and r["packages"] == ["linux-image-6.1"] and r["kernel"]["installed"] == "6.1.0-2"


def test_same_kernel_is_fine():
    e = parse_exposure(BASE + "@kernel 6.1.0-2 6.1.0-2\n")
    assert restart_needed(e, "qemu") == {"reboot": False, "packages": [], "kernel": None, "stale": []}


def test_container_needs_no_reboot_but_service_restart():
    e = parse_exposure(BASE + "@reboot yes\n@kernel 6.1.0-1 6.1.0-2\n@stale 12 nginx\n@stale 13 nginx\n")
    r = restart_needed(e, "lxc")
    assert not r["reboot"] and r["kernel"] is None and r["stale"] == ["nginx"]


def test_unknown_without_root_or_old_scan():
    assert restart_needed(parse_exposure("@uid 1000\n@o x: /usr/bin/x\n"), "qemu") is None
    assert restart_needed({"supported": True, "root": True}, "qemu") is None
    assert restart_needed(None) is None
