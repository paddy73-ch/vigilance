"""Run apt on LXC containers and, one at a time, on the Proxmox host: plan, simulate, execute.

Safety rules, enforced here and not only in the UI:

* LXC containers are changed as root over SSH. The Proxmox host (type "node") only when it is
  the sole target of a request with ``confirm_host`` (checked in the API), only for
  "suggested"/"full_upgrade", and only through ``sudo -n apt-get`` as the unprivileged scan user;
  without a sudo rule the preview says so and nothing runs. On the host the commands run
  detached (nohup) and are polled, so a dropped SSH connection does not leave apt half done -
  Vigilance itself runs in a container on that host. VMs are never changed.
* "suggested" only does what the UI suggests: targeted upgrades of packages whose fix the
  container's package sources offer, and purging obsolete packages whose removal check is
  "ok". Everything else is listed as skipped, with the reason.
* "pkg_upgrade" upgrades exactly the packages the user picked (updates without a finding, e.g. the
  Proxmox packages on the host), each only if the last scan saw a candidate for it.
* "full_upgrade" is ``apt-get update`` + ``apt-get full-upgrade`` with the existing config
  files kept (--force-confdef/--force-confold), non-interactive.
* "kernel_cleanup" removes kernel packages from a container (they are never loaded there) with
  ``purge --autoremove``. "suggested" includes it only if the scan's simulation removes nothing
  but kernel-related packages.
* One batch at a time. Every run is stored (commands, output, exit code). After a batch a
  new scan starts, so the findings reflect the result.
"""

import asyncio
import json
import logging
import uuid
from datetime import datetime
from typing import Dict, List, Optional, Sequence, Set

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vigilance.database.models import ActionRun, DiscoveredTool, Inventory, ProxmoxNode

logger = logging.getLogger(__name__)

KINDS = ("suggested", "full_upgrade", "pkg_upgrade", "kernel_cleanup", "ssh_off", "ssh_on", "ssh_harden", "ssh_unharden",
         "autoupdates_on", "autoupdates_off")
SSH_KINDS = ("ssh_off", "ssh_on")
HARDEN_KINDS = ("ssh_harden", "ssh_unharden", "autoupdates_on", "autoupdates_off")
# "Rückgängig": the action that undoes each kind. apt actions (suggested, full_upgrade, kernel_cleanup) have
# none: a downgrade or reinstall is not a safe undo; the way back is the snapshot / backup in Proxmox.
UNDO = {"ssh_off": "ssh_on", "ssh_on": "ssh_off", "ssh_harden": "ssh_unharden", "ssh_unharden": "ssh_harden",
        "autoupdates_on": "autoupdates_off", "autoupdates_off": "autoupdates_on"}
# kinds for which a stopped container is started, updated, scanned and shut down again
START_KINDS = ("suggested", "full_upgrade", "pkg_upgrade")
STOPPED_NOTE = ("Container ist gestoppt: Vigilance startet ihn, spielt die Updates ein, scannt ihn und fährt ihn "
                "danach wieder herunter. Eine Simulation ist im gestoppten Zustand nicht möglich; die Liste "
                "beruht auf dem letzten Scan, als er lief.")
SSH_STATE = "/var/lib/vigilance/ssh-units"
# Does an SSH server still listen? With ss: sshd on any port, or anything on port 22 (socket
# activation shows systemd there). Without ss: any SSH unit active or an sshd process running.
SSH_LISTENING = """ssh_listening() {
  if command -v ss >/dev/null 2>&1; then
    ss -Hltnp 2>/dev/null | grep -q '"sshd"' && return 0
    ss -Hltn 2>/dev/null | awk '{print $4}' | grep -qE ':22$'
  else
    systemctl is-active -q ssh.socket 2>/dev/null || systemctl is-active -q ssh.service 2>/dev/null || pgrep -x sshd >/dev/null 2>&1
  fi
}
"""
# Stop and disable the SSH server; remember each unit's state ("enabled" or only "active"), so
# "ssh_on" restores exactly that and does not change the boot state of a unit that was only running.
SSH_OFF = SSH_LISTENING + f"""st={SSH_STATE}; mkdir -p "$(dirname "$st")"; : > "$st"
for u in ssh.socket ssh.service; do
  systemctl cat "$u" >/dev/null 2>&1 || continue
  if systemctl is-enabled -q "$u" 2>/dev/null; then echo "$u enabled" >> "$st"
  elif systemctl is-active -q "$u" 2>/dev/null; then echo "$u active" >> "$st"; fi
  systemctl disable --now "$u" || true
done
sleep 1
if ssh_listening; then echo "SSH-Server lauscht noch"; exit 1; fi
echo "SSH-Dienst aus. Gemerkt zum Wiedereinschalten: $(cut -d' ' -f1 "$st" | tr '\\n' ' ')"
"""
SSH_ON = SSH_LISTENING + f"""st={SSH_STATE}; [ -s "$st" ] || echo "ssh.service enabled" > "$st"
while read -r u how; do
  [ -n "$u" ] || continue
  if [ "$how" = enabled ]; then systemctl enable --now "$u"; else systemctl start "$u"; fi
done < "$st"
sleep 1
if ssh_listening; then echo "SSH-Server lauscht wieder ($(cut -d' ' -f1 "$st" | tr '\\n' ' '))"; else echo "SSH-Server lauscht nicht"; exit 1; fi
"""
# Login only with a key: Vigilance's own drop-in, read first (Debian's sshd_config includes sshd_config.d at
# the top, and for sshd the first value wins). PermitRootLogin is only changed from "yes" to "prohibit-password",
# so root keeps logging in with a key. Checked with `sshd -t` before the reload and with `sshd -T` after it;
# on any failure the file is removed again. "ssh_unharden" removes the file.
SSHD_DROPIN = "/etc/ssh/sshd_config.d/00-vigilance.conf"
SSHD_RELOAD = """sshd_reload() {
  if systemctl is-active -q ssh.service 2>/dev/null; then systemctl reload ssh.service
  elif systemctl is-active -q sshd.service 2>/dev/null; then systemctl reload sshd.service
  else echo "sshd läuft nicht als Dienst (Socket-Aktivierung): neue Verbindungen lesen die Einstellung beim Start"; fi
}
"""
SSH_HARDEN = SSHD_RELOAD + f"""f={SSHD_DROPIN}
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\\.d/' /etc/ssh/sshd_config || {{ echo "/etc/ssh/sshd_config bindet sshd_config.d nicht ein; nichts geändert"; exit 1; }}
root=$("$SSHD" -T 2>/dev/null | awk '$1=="permitrootlogin" {{print $2}}')
{{
  echo "# Vigilance: SSH nur mit Schlüssel. Entfernen mit „SSH-Anmeldung wiederherstellen“ oder rm $f"
  echo "PasswordAuthentication no"
  echo "KbdInteractiveAuthentication no"
  echo "PermitEmptyPasswords no"
  if [ "$root" = yes ]; then echo "PermitRootLogin prohibit-password"; fi
}} > "$f"
if ! "$SSHD" -t; then rm -f "$f"; echo "sshd -t meldet einen Fehler; Datei wieder entfernt, nichts geändert"; exit 1; fi
sshd_reload
now=$("$SSHD" -T 2>/dev/null | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin|permitemptypasswords) ' || true)
echo "$now"
if echo "$now" | grep -qE '^(passwordauthentication|kbdinteractiveauthentication|permitemptypasswords) yes|^permitrootlogin yes'; then
  rm -f "$f"; sshd_reload; echo "Einstellung greift nicht (andere Datei hat Vorrang); Datei wieder entfernt"; exit 1
fi
echo "SSH-Anmeldung nur noch mit Schlüssel."
"""
SSH_UNHARDEN = SSHD_RELOAD + f"""f={SSHD_DROPIN}
[ -f "$f" ] || {{ echo "Keine Datei von Vigilance vorhanden; nichts zu tun"; exit 0; }}
rm -f "$f"
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
"$SSHD" -t && sshd_reload
"$SSHD" -T 2>/dev/null | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin|permitemptypasswords) ' || true
echo "Datei von Vigilance entfernt; es gelten wieder die eigenen Einstellungen."
"""
AUTO_UPDATES_FILE = "/etc/apt/apt.conf.d/52vigilance-auto-upgrades"
AUTO_UPDATES_ON = f"""export DEBIAN_FRONTEND=noninteractive
command -v apt-get >/dev/null || {{ echo "Kein apt auf diesem Host; nichts geändert"; exit 1; }}
apt-get update -qq
apt-get install -y -qq unattended-upgrades
cat > {AUTO_UPDATES_FILE} <<'VIGILANCE_AU'
// Vigilance: Sicherheitsupdates automatisch einspielen (unattended-upgrades, Standard: nur die Sicherheitsquellen)
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
VIGILANCE_AU
apt-config dump | grep -E '^APT::Periodic::(Update-Package-Lists|Unattended-Upgrade) '
echo "Automatische Sicherheitsupdates sind eingeschaltet."
"""
AUTO_UPDATES_OFF = f"""f={AUTO_UPDATES_FILE}
[ -f "$f" ] || {{ echo "Keine Datei von Vigilance vorhanden; nichts zu tun"; exit 0; }}
rm -f "$f"
apt-config dump | grep -E '^APT::Periodic::Unattended-Upgrade ' || true
echo "Datei von Vigilance entfernt; unattended-upgrades bleibt installiert, es gelten die eigenen Einstellungen des Hosts."
"""
HARDEN_SCRIPTS = {"ssh_harden": SSH_HARDEN, "ssh_unharden": SSH_UNHARDEN,
                  "autoupdates_on": AUTO_UPDATES_ON, "autoupdates_off": AUTO_UPDATES_OFF}
NODE_KINDS = ("suggested", "full_upgrade", "pkg_upgrade")
DPKG_OPTS = "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
APT_ENV = ("export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1 "
           "APT_LISTCHANGES_FRONTEND=none LC_ALL=C")
SIM_OPTS = "-s -o Debug::NoLocking=1 -o Dir::Log::Planner=/dev/null"
EXEC_TIMEOUT = 1800
POLL_INTERVAL = 5
SIM_TIMEOUT = 180
OUTPUT_LIMIT = 200_000

_lock = asyncio.Lock()
PARALLEL = 4  # containers changed at the same time in one batch
_starting = False
_tasks: set = set()


class ActionBusy(Exception):
    pass


def node_config_for(inv: Inventory):
    from vigilance.config import settings

    return next((c for c in settings.proxmox_nodes if c.scan_host), None) if inv.type == "node" else None


def blocked_reason(inv: Inventory, kind: str = "suggested") -> Optional[str]:
    """Why Vigilance must not change this host with this kind of action, or None."""
    if inv.type == "node":
        if kind not in NODE_KINDS:
            return "Auf dem Proxmox-Host nicht verfügbar."
        if not node_config_for(inv):
            return "Der Proxmox-Host wird nicht gescannt (scan_host)."
    elif inv.type == "qemu":
        from vigilance.config import configured_vm_ids
        if inv.vmid not in configured_vm_ids():
            return "VM ist nicht für den Scan eingetragen (config.yaml, vms)."
        if kind == "kernel_cleanup":
            return "Eine VM nutzt ihren eigenen Kernel."
    elif inv.type != "lxc":
        return "Nicht unterstützt."
    if inv.status != "running":
        # a stopped container is started for an update and shut down again afterwards (see power.py)
        if not (inv.type == "lxc" and kind in START_KINDS):
            return "Host läuft nicht."
        if not inv.os_id:
            return "Host läuft nicht und wurde noch nie gescannt."
    elif inv.last_scan_status != "ok":
        return "Beim letzten Scan nicht erreichbar."
    if (inv.os_id or "") not in ("debian", "ubuntu"):
        return "Nur Debian und Ubuntu (apt) werden unterstützt."
    return None


def kernel_info(inv: Inventory) -> Optional[dict]:
    try:
        return (json.loads(inv.removal_check or "{}") or {}).get("kernel")
    except ValueError:
        return None


BUILD_PREFIX = "build_tools."  # app_settings key + inventory id: "keep" or "remove", as answered in the UI


def build_info(inv: Inventory) -> Optional[dict]:
    try:
        return (json.loads(inv.removal_check or "{}") or {}).get("build")
    except ValueError:
        return None


async def build_decision(db: AsyncSession, inv: Inventory) -> Optional[str]:
    from vigilance.database import crud
    value = await crud.get_setting(db, BUILD_PREFIX + str(inv.id))
    return value if value in ("keep", "remove") else None


def build_plan(info: Optional[dict], decision: Optional[str], sudo: str = "") -> dict:
    """What "Vorschläge umsetzen" does with the compilers / build tools and old kernel headers of a host.

    Headers of kernels that are no longer installed are always suggested. The tools only after the user
    answered "nicht mehr nötig", with --autoremove. Unrelated packages that autoremove would take along only
    because they are marked "automatically installed" (on pve: sudo) are kept with apt's "name+" syntax,
    which also marks them as manually installed; one apt-get command, so the preview simulates it and the
    sudo rule for apt-get covers it on the Proxmox host. Packages that depend on the tools cannot be kept:
    then nothing is suggested."""
    from vigilance.discovery.removal import _PKG_NAME_RE
    out = {"command": None, "skipped": [], "note": None, "packages": []}
    if not info:
        return out
    old = info.get("old_headers") or []
    old_ok = bool(old) and not info.get("old_extra")
    if old and not old_ok:
        out["skipped"].append({"package": ", ".join(old),
                               "reason": "würde zusätzlich entfernen: " + ", ".join(info["old_extra"])})
    roots = info.get("roots") or []
    keep: List[str] = []
    if roots and decision == "remove":
        if info.get("error"):
            out["skipped"].append({"package": ", ".join(roots), "reason": "Simulation fehlgeschlagen: " + info["error"]})
            roots = []
        elif info.get("plain_extra"):
            out["skipped"].append({"package": ", ".join(roots),
                                   "reason": "würde zusätzlich entfernen, weil davon abhängig: " + ", ".join(info["plain_extra"])})
            roots = []
        else:
            keep = [p for p in info.get("extra") or [] if _PKG_NAME_RE.match(p)]
            if keep:
                out["note"] = ("markiert " + ", ".join(keep) + " als manuell installiert, damit --autoremove es "
                               "nicht mitnimmt")
    else:
        roots = []
    packages = roots + (old if old_ok else [])
    if packages:
        out["packages"] = packages
        out["command"] = (f"{sudo}apt-get purge -y {'--autoremove ' if roots else ''}" + " ".join(packages)
                          + "".join(f" {k}+" for k in keep))
    return out


def kernel_command(info: dict) -> str:
    names = [p["name"] for p in info["packages"]]
    return "apt-get purge -y --autoremove " + " ".join(names)


async def plan(db: AsyncSession, inv: Inventory, kind: str, packages: Optional[Sequence[str]] = None) -> dict:
    """Commands for one host, plus what is skipped and why. packages: only for "pkg_upgrade"."""
    if kind not in KINDS:
        raise ValueError(kind)
    node = inv.type == "node"
    result = {"host_id": inv.id, "host": inv.name, "type": inv.type, "kind": kind, "commands": [], "skipped": [],
              "blocked": blocked_reason(inv, kind)}
    if result["blocked"]:
        return result
    sudo = "sudo -n " if node else ""
    if inv.status != "running":
        from vigilance.discovery import access
        pnode = await db.get(ProxmoxNode, inv.proxmox_node_id)
        if access.mode_for(pnode.name if pnode else None) != "pct":
            result["blocked"] = ("Host läuft nicht. Gestoppte Container startet Vigilance nur im Zugang "
                                 "„Über den Proxmox-Host (pct)“.")
            return result
        result["stopped"] = True

    if kind == "full_upgrade":
        # Proxmox documents dist-upgrade (same as full-upgrade) for the host
        result["commands"] = [f"{sudo}apt-get update",
                              f"{sudo}apt-get -y {DPKG_OPTS} {'dist-upgrade' if node else 'full-upgrade'}"]
        return result

    if kind == "pkg_upgrade":
        from vigilance.discovery.removal import _PKG_NAME_RE
        try:
            cands = (json.loads(inv.upgrade_check or "null") or {}).get("candidates") or {}
        except ValueError:
            cands = {}
        picked = sorted({p for p in packages or [] if _PKG_NAME_RE.match(p) and p in cands})
        result["skipped"] += [{"package": p, "reason": "Laut letztem Scan kein Update in den Paketquellen"}
                              for p in sorted(set(packages or [])) if p not in picked]
        if picked:
            result["commands"] = [f"{sudo}apt-get update",
                                  f"{sudo}apt-get install -y {DPKG_OPTS} --only-upgrade " + " ".join(picked)]
        return result

    if kind in HARDEN_KINDS:
        # containers and configured VMs (Vigilance reaches VMs with its key, so key-only login keeps it in)
        if kind.startswith("autoupdates") and inv.type == "node":
            result["blocked"] = "Der Proxmox-Host wird nicht automatisch aktualisiert; Updates dort nur einzeln und mit Bestätigung."
            return result
        result["commands"] = [HARDEN_SCRIPTS[kind]]
        return result

    if kind in SSH_KINDS:
        from vigilance.discovery import access
        if inv.type != "lxc":
            result["blocked"] = "Nur für Container; VMs brauchen SSH für den Zugang."
            return result
        pnode = await db.get(ProxmoxNode, inv.proxmox_node_id)
        if access.mode_for(pnode.name if pnode else None) != "pct":
            result["blocked"] = ("Vigilance greift per SSH auf diesen Container zu. Erst unter Einstellungen, "
                                 "Proxmox und SSH, auf „Über den Proxmox-Host (pct)“ umstellen.")
            return result
        result["commands"] = [SSH_OFF if kind == "ssh_off" else SSH_ON]
        return result

    if kind == "kernel_cleanup":
        info = kernel_info(inv)
        if not info:
            result["blocked"] = "Keine Kernel-Pakete im Container (laut letztem Scan)."
        else:
            result["commands"] = [kernel_command(info)]
        return result

    from vigilance.api.routes.views import get_host  # late import: views imports a lot

    host = await get_host(inventory_id=inv.id, db=db, _=None)
    upgrades, removals = set(), set()
    for g in host["patchable_list"]:
        remedy = g["remedy"]
        if remedy["action"] == "upgrade":
            avail = remedy["availability"]
            ok = g["binaries"] if avail["status"] == "unknown" else avail["installable"]
            upgrades.update(ok)
            for b in g["binaries"]:
                if b not in ok:
                    reason = ("Paketquelle bietet nur eine Version unter dem Fix" if b in avail.get("older", [])
                              else "Fix nicht in den Paketquellen")
                    result["skipped"].append({"package": b, "reason": reason})
        elif remedy["action"] == "remove":
            risk = remedy.get("risk") or {}
            if risk.get("status") == "ok":
                removals.update(g["binaries"])
            else:
                reason = ("Risikoprüfung: vor dem Entfernen prüfen" if risk.get("status") == "check"
                          else "Risikoprüfung noch nicht gelaufen")
                result["skipped"] += [{"package": b, "reason": reason} for b in g["binaries"]]
    if upgrades:
        result["commands"] += [f"{sudo}apt-get update",
                               f"{sudo}apt-get install -y {DPKG_OPTS} --only-upgrade " + " ".join(sorted(upgrades))]
    if removals:
        result["commands"].append(f"{sudo}apt-get purge -y " + " ".join(sorted(removals)))
    build = build_plan(build_info(inv), await build_decision(db, inv), sudo)
    if build["command"]:
        result["commands"].append(build["command"])
    result["skipped"] += build["skipped"]
    if not node:
        info = kernel_info(inv)
        if info:
            if info.get("extra") or info.get("error"):
                why = ("würde zusätzlich entfernen: " + ", ".join(info["extra"])) if info.get("extra") else info["error"]
                result["skipped"].append({"package": "Kernel im Container",
                                          "reason": f"{why}. Mit „Kernel aufräumen“ einzeln ausführen."})
            else:
                result["commands"].append(kernel_command(info))
    return result


async def hosts_with_suggestions(db: AsyncSession, inventories: List[Inventory]) -> List[int]:
    """Hosts where "Vorschläge umsetzen" would run something (same rules as plan()).
    Hosts without fixable packages or kernel packages are skipped without planning."""
    from vigilance.api.routes.views import host_summaries

    counts = {h["id"]: h for h in await host_summaries(db)}
    out = []
    for inv in inventories:
        h = counts.get(inv.id) or {}
        if not (h.get("upgrade_packages") or h.get("remove_packages") or kernel_info(inv) or build_info(inv)):
            continue
        p = await plan(db, inv, "suggested")
        if not p["blocked"] and p["commands"]:
            out.append(inv.id)
    return out


def script(commands: Sequence[str]) -> str:
    return "\n".join(["set -e", APT_ENV, *commands])


def simulation_script(commands: Sequence[str]) -> str:
    """Same commands as a simulation: no `apt-get update` (it changes the package lists), -s for the
    rest, and without sudo (a simulation needs no root)."""
    plain = [c.removeprefix("sudo -n ") for c in commands]
    sim = [c.replace("apt-get ", f"apt-get {SIM_OPTS} ", 1) for c in plain if c != "apt-get update"]
    return "\n".join([APT_ENV, *sim])


def parse_simulation(output: str) -> dict:
    """Inst/Remv/Purg lines of apt-get -s."""
    changes = {"upgrade": [], "install": [], "remove": []}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        if parts[0] == "Inst":
            name = parts[1]
            if len(parts) > 2 and parts[2].startswith("["):
                new = line.split("(", 1)[1].split()[0] if "(" in line else ""
                changes["upgrade"].append(f"{name} {parts[2].strip('[]')} → {new}".strip())
            else:
                new = line.split("(", 1)[1].split()[0] if "(" in line else ""
                changes["install"].append(f"{name} {new}".strip())
        elif parts[0] in ("Remv", "Purg"):
            changes["remove"].append(parts[1])
    return changes


async def _ssh_target(db: AsyncSession, inv: Inventory) -> dict:
    from vigilance.discovery.orchestrator import DiscoveryOrchestrator

    node = await db.get(ProxmoxNode, inv.proxmox_node_id)
    target = DiscoveryOrchestrator(db)._get_ssh_config_for_target(node, inv)
    if not target:
        raise RuntimeError("Keine SSH-Verbindung konfiguriert")
    cfg = node_config_for(inv)
    if inv.type == "node":
        if not cfg:
            raise RuntimeError("Proxmox-Host nicht konfiguriert")
        target = {**target, "host": cfg.ssh_host, "user": cfg.host_user}
    return target


SUDO_CHECK = "sudo -n -l /usr/bin/apt-get >/dev/null 2>&1 && echo VIGILANCE_SUDO_OK"
SUDO_MISSING = ("sudo-Regel für apt-get fehlt: Der Scan-Benutzer darf apt-get nicht als root ausführen. "
                "Die Regel steht unter Verwaltung, Grenzen, Abschnitt Aktionen.")


async def _run_detached(target: dict, body: str, timeout: int):
    """Start the script with nohup on the host and poll for its exit code.

    The SSH connection only starts and polls; apt keeps running if it drops (for example
    when an upgrade restarts something Vigilance's own container depends on).
    """
    start = (
        'd="$HOME/.vigilance-action"; mkdir -p "$d"; rm -f "$d/rc" "$d/log"\n'
        "cat > \"$d/run.sh\" <<'VIGILANCE_SCRIPT'\n" + body + "\nVIGILANCE_SCRIPT\n"
        'S=""; command -v setsid >/dev/null && S=setsid\n'
        '$S nohup sh -c \'sh "$1" > "$2" 2>&1; echo $? > "$3"\' _ "$d/run.sh" "$d/log" "$d/rc" '
        '> /dev/null 2>&1 < /dev/null &\n'
        "echo VIGILANCE_STARTED"
    )
    res = await _run(target, start, 60)
    if "VIGILANCE_STARTED" not in (res.stdout or ""):
        return res
    waited = 0
    while waited < timeout:
        await asyncio.sleep(POLL_INTERVAL)
        waited += POLL_INTERVAL
        try:
            poll = await _run(target, 'cat "$HOME/.vigilance-action/rc" 2>/dev/null', 30)
        except Exception:  # connection may drop while the host upgrades; keep polling
            continue
        code = (poll.stdout or "").strip()
        if code.isdigit():
            log = await _run(target, f'tail -c {OUTPUT_LIMIT} "$HOME/.vigilance-action/log"', 60)
            log.exit_code = int(code)
            return log
    raise TimeoutError(f"Kein Ergebnis nach {timeout} s; apt läuft auf dem Host eventuell noch.")


async def _run(target: dict, body: str, timeout: int):
    from vigilance.discovery.ssh import get_ssh_pool

    client = get_ssh_pool().get_client(target["host"], target["port"], target["user"],
                                       target["key_path"], target["known_hosts"], timeout)
    command = f"sh -s 2>&1 <<'VIGILANCE_EOF'\n{body}\nVIGILANCE_EOF"
    # paramiko blocks: keep the event loop free while apt runs
    return await asyncio.to_thread(client.run_command, command, timeout)


async def preview(db: AsyncSession, inventories: List[Inventory], kind: str,
                  packages: Optional[Sequence[str]] = None) -> List[dict]:
    """Plan + simulation for each host (read-only)."""
    plans = [await plan(db, inv, kind, packages) for inv in inventories]
    targets: Dict[int, dict] = {}
    for p, inv in zip(plans, inventories):
        if not p["blocked"] and p["commands"]:
            targets[inv.id] = await _ssh_target(db, inv)

    async def simulate(p):
        if p["host_id"] not in targets:
            return p
        if p.get("stopped"):  # nothing can run in a stopped container
            p["note"] = STOPPED_NOTE
            return p
        if kind.startswith("autoupdates"):
            p["note"] = ("Installiert unattended-upgrades und schreibt " + AUTO_UPDATES_FILE + " (tägliche Paketlisten und "
                         "Sicherheitsupdates). Eingespielt werden nur die Sicherheitsquellen der Distribution; ein "
                         "Neustart bleibt Sache des Hosts.") if kind == "autoupdates_on" else \
                        "Entfernt " + AUTO_UPDATES_FILE + "; das Paket bleibt installiert."
            return p
        if kind in HARDEN_KINDS:  # nothing to simulate: show what will happen
            p["note"] = ("Schreibt " + SSHD_DROPIN + " (PasswordAuthentication, KbdInteractiveAuthentication und "
                         "PermitEmptyPasswords auf no; PermitRootLogin yes wird zu prohibit-password), prüft mit "
                         "sshd -t und lädt den SSH-Server neu. Bestehende Verbindungen bleiben. Danach nur noch "
                         "Anmeldung mit Schlüssel: wer bisher ein Passwort nutzt, braucht vorher einen Schlüssel.") \
                if kind == "ssh_harden" else ("Entfernt " + SSHD_DROPIN + " und lädt den SSH-Server neu; es gelten "
                                               "wieder die eigenen Einstellungen des Hosts.")
            return p
        if kind in SSH_KINDS:  # nothing to simulate: show what will happen
            p["note"] = ("Stoppt den SSH-Server und schaltet ihn beim Start ab (ssh.socket / ssh.service); merkt sich, "
                         "was an war. Zugang bleibt über „pct enter“ auf dem Proxmox-Host.") if kind == "ssh_off" else \
                        "Schaltet die zuvor abgeschalteten SSH-Einheiten wieder ein."
            return p
        if p.get("type") == "node":
            check = await _run(targets[p["host_id"]], SUDO_CHECK, 30)
            if "VIGILANCE_SUDO_OK" not in (check.stdout or ""):
                p["blocked"] = SUDO_MISSING
                return p
        res = await _run(targets[p["host_id"]], simulation_script(p["commands"]), SIM_TIMEOUT)
        if res.exit_code != 0:
            p["simulation_error"] = (res.stdout or res.stderr or "Simulation fehlgeschlagen")[-2000:]
        else:
            p["changes"] = parse_simulation(res.stdout)
        return p

    sem = asyncio.Semaphore(4)
    by_id = {inv.id: inv for inv in inventories}
    # loaded before the parallel part: the request's DB session must not be used by several tasks at once
    nodes = {n.id: n for n in (await db.execute(select(ProxmoxNode))).scalars()}

    async def snapshot_check(p):
        inv = by_id.get(p["host_id"])
        node = nodes.get(inv.proxmox_node_id) if inv else None
        if p["host_id"] in targets and inv and node and inv.type in ("lxc", "qemu"):
            from vigilance.actions import snapshots
            p["snapshot_possible"], p["snapshot_reason"] = await snapshots.can_snapshot(node, inv)

    async def bounded(p):
        async with sem:
            await snapshot_check(p)
            return await simulate(p)

    return list(await asyncio.gather(*(bounded(p) for p in plans)))


def is_busy() -> bool:
    return _starting or _lock.locked()


async def start_batch(db: AsyncSession, inventories: List[Inventory], kind: str, user: Optional[str],
                      snapshot: bool = False, no_snapshot: Optional[Set[int]] = None,
                      packages: Optional[Sequence[str]] = None) -> str:
    """Create the runs and execute them in the background. Returns the batch id. With ``snapshot``,
    each container / VM gets a snapshot right before its commands run (not the Proxmox host)."""
    global _starting
    if is_busy():
        raise ActionBusy()
    _starting = True
    try:
        batch_id = str(uuid.uuid4())
        for inv in inventories:
            p = await plan(db, inv, kind, packages)
            status = "queued"
            note = None
            if p["blocked"]:
                status, note = "skipped", p["blocked"]
            elif not p["commands"]:
                status, note = "skipped", "Nichts zu tun."
            db.add(ActionRun(batch_id=batch_id, inventory_id=inv.id, host_name=inv.name, kind=kind, status=status,
                             commands=json.dumps(p["commands"]), skipped=json.dumps(p["skipped"]),
                             output=note, created_by=user,
                             snapshot_requested=bool(snapshot) and inv.type in ("lxc", "qemu")
                             and inv.id not in (no_snapshot or set())))
        await db.commit()
        task = asyncio.create_task(_execute(batch_id), name=f"actions-{batch_id}")
        _tasks.add(task)
        task.add_done_callback(_tasks.discard)
        return batch_id
    finally:
        _starting = False


async def _execute(batch_id: str):
    """Run a batch: hosts with apt-cacher-ng first and alone (the others may download through it),
    then the rest in parallel, at most PARALLEL at a time. Each run has its own DB session."""
    from vigilance.core.scheduler import trigger_scan_now
    from vigilance.database.base import async_session_maker

    async with _lock:
        async with async_session_maker() as db:
            runs = (await db.execute(
                select(ActionRun.id, ActionRun.inventory_id).where(
                    ActionRun.batch_id == batch_id, ActionRun.status == "queued").order_by(ActionRun.id)
            )).all()
            inv_ids = [r.inventory_id for r in runs if r.inventory_id]
            proxies = set((await db.execute(
                select(DiscoveredTool.inventory_id).where(
                    DiscoveredTool.inventory_id.in_(inv_ids), DiscoveredTool.tool_name == "apt-cacher-ng")
            )).scalars().all()) if inv_ids else set()
        first = [r.id for r in runs if r.inventory_id in proxies]
        rest = [r.id for r in runs if r.inventory_id not in proxies]

        host_of = {r.id: r.inventory_id for r in runs}
        changed_hosts: Set[int] = set()  # only these are read again afterwards
        started: Dict[int, int] = {}  # run id -> inventory id of containers Vigilance started

        async def one(run_id):
            if await _execute_run(run_id, started) and host_of.get(run_id):
                changed_hosts.add(host_of[run_id])

        for run_id in first:
            await one(run_id)
        sem = asyncio.Semaphore(max(1, PARALLEL))

        async def bounded(run_id):
            async with sem:
                await one(run_id)

        await asyncio.gather(*(bounded(r) for r in rest))
    hosts = sorted(changed_hosts)
    if started:
        # scan while the started containers still run, so their packages are current, then shut them down
        try:
            if hosts:
                await trigger_scan_now(wait=True, hosts=hosts)
        except Exception:
            logger.exception("Scan after actions failed")
        await _shutdown_started(started)
    elif hosts:
        try:
            await trigger_scan_now(hosts=hosts)
        except Exception:
            logger.exception("Scan after actions could not be started")


async def _shutdown_started(started: Dict[int, int]) -> None:
    """Shut down the containers Vigilance started for an update and note it on their runs."""
    from vigilance.actions import power
    from vigilance.database.base import async_session_maker
    async with async_session_maker() as db:
        for run_id, inv_id in started.items():
            run = await db.get(ActionRun, run_id)
            inv = await db.get(Inventory, inv_id)
            node = await db.get(ProxmoxNode, inv.proxmox_node_id) if inv else None
            ok, why = await power.shutdown(node, inv) if node else (False, "Host nicht mehr vorhanden")
            note = ("Container nach Update und Scan wieder heruntergefahren." if ok
                    else f"Container läuft noch: Herunterfahren fehlgeschlagen ({why}). Bitte in Proxmox stoppen.")
            if ok and inv:
                inv.status = "stopped"
            if run:
                run.output = ((run.output or "") + "\n" + note).strip()
            await db.commit()


async def _wait_ready(target: dict, timeout: int = 90) -> bool:
    """After a start: wait until commands run in the container and it has a default route (apt needs it)."""
    waited = 0
    while waited < timeout:
        try:
            res = await _run(target, "ip route show default 2>/dev/null | grep -q . || ip -6 route show default | grep -q .", 15)
            if res.exit_code == 0:
                await asyncio.sleep(3)  # DNS and the like settle
                return True
        except Exception:
            pass
        await asyncio.sleep(3)
        waited += 3
    return False


async def _execute_run(run_id: int, started: Optional[Dict[int, int]] = None) -> bool:
    """Execute one queued run. Returns True if commands ran (successful or not). A stopped container is
    started first and recorded in ``started`` (the batch shuts it down after the scan)."""
    from vigilance.database.base import async_session_maker

    async with async_session_maker() as db:
        run = await db.get(ActionRun, run_id)
        inv = await db.get(Inventory, run.inventory_id) if run.inventory_id else None
        reason = blocked_reason(inv, run.kind) if inv else "Host nicht mehr vorhanden."
        if reason:  # checked again right before anything runs
            run.status, run.output = "skipped", reason
            await db.commit()
            return False
        run.status, run.started_at = "running", datetime.utcnow()
        await db.commit()
        changed = False
        if run.snapshot_requested:
            from vigilance.actions import snapshots
            node = await db.get(ProxmoxNode, inv.proxmox_node_id)
            possible, why_not = await snapshots.can_snapshot(node, inv)
            if possible is False:  # e.g. a bind mount: a backup (vzdump) instead
                from vigilance.database import crud
                storage = (await crud.get_setting(db, snapshots.BACKUP_KEY)) or None
                ok, why = await snapshots.backup(node, inv, storage)
                what, name = "Sicherung (vzdump)", snapshots.BACKUP_PREFIX + (storage or "Standardspeicher")
                why = f"{why} (kein Snapshot möglich: {why_not})" if not ok else None
            else:
                name = snapshots.snapshot_name()
                ok, why = await snapshots.create(node, inv, name)
                what = "Snapshot"
            if not ok:  # no snapshot / backup, no change
                run.status = "failed"
                run.output = f"{what} fehlgeschlagen: {why}. Auf diesem Host wurde nichts geändert."
                run.finished_at = datetime.utcnow()
                await db.commit()
                return False
            run.snapshot = name[:64]
            await db.commit()
        if inv.status != "running" and inv.type == "lxc":
            from vigilance.actions import power
            node = await db.get(ProxmoxNode, inv.proxmox_node_id)
            ok, why = await power.start(node, inv)
            if not ok:
                run.status, run.output = "failed", f"Start fehlgeschlagen: {why}. Auf diesem Host wurde nichts geändert."
                run.finished_at = datetime.utcnow()
                await db.commit()
                return False
            if started is not None:
                started[run.id] = inv.id
            run.output = "Container für das Update gestartet."
            await db.commit()
            if not await _wait_ready(await _ssh_target(db, inv)):
                run.status = "failed"
                run.output += "\nNach dem Start nicht bereit (kein Netz nach 90 s). Nichts geändert; er wird wieder heruntergefahren."
                run.finished_at = datetime.utcnow()
                await db.commit()
                return False
        try:
            target = await _ssh_target(db, inv)
            body = script(json.loads(run.commands))
            if inv.type == "node":
                res = await _run_detached(target, body, EXEC_TIMEOUT)
            else:
                res = await _run(target, body, EXEC_TIMEOUT)
            out = res.stdout or res.stderr or ""
            prefix = (run.output + "\n") if run.output else ""
            run.output = (prefix + out)[-OUTPUT_LIMIT:]
            run.exit_code = res.exit_code
            run.status = "ok" if res.exit_code == 0 else "failed"
            changed = True
        except Exception as exc:  # the other hosts carry on
            logger.exception("Action on %s failed", run.host_name)
            run.status, run.output = "failed", f"{type(exc).__name__}: {exc}"
        run.finished_at = datetime.utcnow()
        await db.commit()
        if changed and (run.kind in SSH_KINDS or run.kind in HARDEN_KINDS):
            await refresh_exposure(db, inv)
        return changed


async def refresh_exposure(db: AsyncSession, inv: Inventory) -> bool:
    """Read the listening ports of one host again right away, so the threat page shows the result of
    an SSH action without waiting for the scan of all hosts (that takes minutes)."""
    from vigilance.discovery.exposure import check_exposure
    try:
        t = await _ssh_target(db, inv)
        exposure = await asyncio.to_thread(
            asyncio.run, check_exposure(t["host"], t["port"], t["user"], t["key_path"], t["known_hosts"]))
        if not exposure:
            return False
        await db.refresh(inv)
        data = json.loads(inv.removal_check or "{}") or {}
        data["exposure"] = exposure
        inv.removal_check = json.dumps(data)
        await db.commit()
        return True
    except Exception as exc:  # the scan after the batch catches up
        logger.warning("Exposure refresh on %s failed: %s", inv.name, exc)
        return False


async def mark_interrupted(db: AsyncSession) -> int:
    """At startup: runs that were queued or running when the app stopped."""
    runs = (await db.execute(select(ActionRun).where(ActionRun.status.in_(["queued", "running"])))).scalars().all()
    for run in runs:
        run.status = "interrupted"
        run.finished_at = run.finished_at or datetime.utcnow()
        run.output = (run.output or "") + "\nAbgebrochen: Vigilance wurde während der Ausführung neu gestartet."
    return len(runs)
