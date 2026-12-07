"""SSH login hardening: scan parsing, the list on the threat page, the plan and the shell script itself."""

import os
import stat
import subprocess
from types import SimpleNamespace

import pytest

from vigilance.actions import runner
from vigilance.api.routes.threats import ssh_weak_hosts
from vigilance.database import crud
from vigilance.discovery.exposure import parse_exposure, sshd_listening, sshd_weaknesses

SSHD_LISTEN = ("@uid 0\n@listen 100 tcp 0.0.0.0:22 sshd\n@net 100 /usr/sbin/sshd\n"
               "@o openssh-server: /usr/sbin/sshd\n")


def test_parse_sshd_and_weaknesses():
    e = parse_exposure(SSHD_LISTEN + "@sshd passwordauthentication yes\n@sshd permitrootlogin without-password\n"
                       "@sshd kbdinteractiveauthentication no\n@sshd permitemptypasswords no\n@sshd usepam yes\n")
    assert e["sshd"]["passwordauthentication"] == "yes"
    assert [w["key"] for w in sshd_weaknesses(e)] == ["passwordauthentication"]  # key-only root login is fine
    assert sshd_listening(e)
    root = parse_exposure(SSHD_LISTEN + "@sshd passwordauthentication no\n@sshd permitrootlogin yes\n")
    assert [w["key"] for w in sshd_weaknesses(root)] == ["permitrootlogin"]
    ok = parse_exposure(SSHD_LISTEN + "@sshd passwordauthentication no\n@sshd permitrootlogin prohibit-password\n")
    assert sshd_weaknesses(ok) == []
    # no root / no sshd: unknown, not "fine"
    assert parse_exposure("@uid 1000\n")["sshd"] is None and sshd_weaknesses(parse_exposure("@uid 1000\n")) is None
    # keyboard-interactive without PAM has no password backend
    nopam = parse_exposure(SSHD_LISTEN + "@sshd kbdinteractiveauthentication yes\n@sshd usepam no\n")
    assert sshd_weaknesses(nopam) == []
    assert not sshd_listening(parse_exposure("@uid 0\n@listen 1 tcp 127.0.0.1:22 sshd\n"))


def test_ssh_weak_hosts_only_listening_guests():
    weak = {"exposure": parse_exposure(SSHD_LISTEN + "@sshd passwordauthentication yes\n")}
    quiet = {"exposure": parse_exposure("@uid 0\n@sshd passwordauthentication yes\n")}
    hosts = [SimpleNamespace(id=1, name="websites", ip_address="192.0.2.121", type="lxc", vmid=121, status="running"),
             SimpleNamespace(id=2, name="quiet", ip_address=None, type="lxc", vmid=122, status="running"),
             SimpleNamespace(id=3, name="pve", ip_address=None, type="node", vmid=None, status="running"),
             SimpleNamespace(id=4, name="off", ip_address=None, type="lxc", vmid=124, status="stopped")]
    out = ssh_weak_hosts(hosts, {1: weak, 2: quiet, 3: weak, 4: weak})
    assert [x["host"]["name"] for x in out] == ["websites"]
    assert out[0]["issues"][0]["key"] == "passwordauthentication"


@pytest.mark.asyncio
async def test_harden_plan_never_on_node(db_session):
    node = await crud.create_proxmox_node(db_session, name="pve-h", url="x", token_id="t", token_secret="s")
    ct = await crud.upsert_inventory(db_session, proxmox_node_id=node.id, vmid=160, name="ct", type="lxc", status="running")
    ct.last_scan_status, ct.os_id = "ok", "debian"
    host = await crud.upsert_inventory(db_session, proxmox_node_id=node.id, vmid=0, name="pve", type="node", status="running")
    host.last_scan_status, host.os_id = "ok", "debian"
    await db_session.commit()
    p = await runner.plan(db_session, ct, "ssh_harden")
    assert p["blocked"] is None and runner.SSHD_DROPIN in p["commands"][0]
    assert (await runner.plan(db_session, ct, "ssh_unharden"))["commands"] == [runner.SSH_UNHARDEN]
    assert (await runner.plan(db_session, host, "ssh_harden"))["blocked"]


FAKE_SSHD = r"""#!/bin/sh
# -t: valid unless BROKEN; -T: values, the drop-in (first match wins) over the base settings
[ "$1" = -t ] && { [ -f "$ROOT/broken" ] && exit 1; exit 0; }
d="$ROOT/etc/ssh/sshd_config.d/00-vigilance.conf"
v() { if [ -f "$d" ] && [ ! -f "$ROOT/ignored" ] && grep -qi "^$1 " "$d"; then grep -i "^$1 " "$d" | awk '{print tolower($2)}'; else echo "$2"; fi; }
echo "passwordauthentication $(v PasswordAuthentication yes)"
echo "kbdinteractiveauthentication $(v KbdInteractiveAuthentication no)"
echo "permitrootlogin $(v PermitRootLogin ${BASE_ROOT:-without-password})"
echo "permitemptypasswords $(v PermitEmptyPasswords no)"
"""
FAKE_SYSTEMCTL = "#!/bin/sh\necho \"systemctl $*\" >> \"$ROOT/log\"\nexit 0\n"


def _run(tmp_path, body, **env):
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    for name, text in (("sshd", FAKE_SSHD), ("systemctl", FAKE_SYSTEMCTL)):
        f = bin_ / name
        f.write_text(text)
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    (tmp_path / "etc/ssh/sshd_config.d").mkdir(parents=True, exist_ok=True)
    (tmp_path / "etc/ssh/sshd_config").write_text(f"Include {tmp_path}/etc/ssh/sshd_config.d/*.conf\n")
    script = runner.script([body]).replace("/etc/ssh", str(tmp_path / "etc/ssh"))
    return subprocess.run(["sh", "-c", script], capture_output=True, text=True,
                          env={**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "ROOT": str(tmp_path), **env})


def test_harden_script_writes_checks_and_reloads(tmp_path):
    r = _run(tmp_path, runner.SSH_HARDEN)
    assert r.returncode == 0, r.stdout + r.stderr
    conf = (tmp_path / "etc/ssh/sshd_config.d/00-vigilance.conf").read_text()
    assert "PasswordAuthentication no" in conf and "PermitRootLogin" not in conf  # key-only root stays
    assert "systemctl reload ssh.service" in (tmp_path / "log").read_text()
    assert "passwordauthentication no" in r.stdout
    r = _run(tmp_path, runner.SSH_UNHARDEN)
    assert r.returncode == 0 and not (tmp_path / "etc/ssh/sshd_config.d/00-vigilance.conf").exists()


def test_harden_script_root_yes_becomes_key_only(tmp_path):
    r = _run(tmp_path, runner.SSH_HARDEN, BASE_ROOT="yes")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "PermitRootLogin prohibit-password" in (tmp_path / "etc/ssh/sshd_config.d/00-vigilance.conf").read_text()


def test_harden_script_rolls_back(tmp_path):
    (tmp_path / "broken").write_text("")
    r = _run(tmp_path, runner.SSH_HARDEN)
    assert r.returncode == 1 and not (tmp_path / "etc/ssh/sshd_config.d/00-vigilance.conf").exists()
    (tmp_path / "broken").unlink()
    (tmp_path / "ignored").write_text("")  # another file wins: the drop-in does not take effect
    r = _run(tmp_path, runner.SSH_HARDEN)
    assert r.returncode == 1 and "greift nicht" in r.stdout
    assert not (tmp_path / "etc/ssh/sshd_config.d/00-vigilance.conf").exists()


def test_harden_script_needs_include(tmp_path):
    _run(tmp_path, "true")
    (tmp_path / "etc/ssh/sshd_config").write_text("PasswordAuthentication yes\n")
    script = runner.script([runner.SSH_HARDEN]).replace("/etc/ssh", str(tmp_path / "etc/ssh"))
    r = subprocess.run(["sh", "-c", script], capture_output=True, text=True,
                       env={**os.environ, "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}", "ROOT": str(tmp_path)})
    assert r.returncode == 1 and "nicht ein" in r.stdout
