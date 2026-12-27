#!/bin/sh
# Vigilance: which installed packages running processes use, and which listen on a port. Read-only.
# Vigilance pipes this file to `sh -s` on each host. On a Proxmox host scanned as an unprivileged user
# it can also be installed as /usr/local/sbin/vigilance-exposure and allowed via sudo (no arguments),
# see README, "Threat ranking".
echo "@uid $(id -u)"
command -v dpkg-query >/dev/null 2>&1 || { echo "@nodpkg"; exit 0; }
paths() { awk '$6 ~ /^\// {print $6}' "$@" 2>/dev/null; }
# processes with another root directory (Docker containers) see other files than dpkg knows;
# systemd services with their own mount namespace keep the same root and are included
same() { [ "/proc/$1/root/" -ef / ]; }
LST=""
if command -v ss >/dev/null 2>&1; then
  LST=$(ss -Hltnup 2>/dev/null)
else
  echo "@noss"
fi
printf '%s\n' "$LST" | while read -r net st rq sq local peer rest; do
  [ -n "$local" ] || continue
  for p in $(printf '%s\n' "$rest" | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
    echo "@listen $p $net $local $(cat /proc/$p/comm 2>/dev/null)"
  done
done
for p in $(printf '%s\n' "$LST" | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
  same "$p" || continue
  { readlink "/proc/$p/exe"; paths "/proc/$p/maps"; } 2>/dev/null | sort -u | sed "s|^|@net $p |"
done
for d in /proc/[0-9]*; do same "${d#/proc/}" || continue; readlink "$d/exe"; paths "$d/maps"; done 2>/dev/null \
  | sed 's/ (deleted)$//' | sort -u \
  | while read -r f; do echo "$f"; case "$f" in /usr/*) echo "${f#/usr}";; esac; done \
  | tr '\n' '\0' | xargs -0 -r dpkg-query -S 2>/dev/null | grep -v '^diversion ' | sed 's/^/@o /'
# firewall inside the host (nftables, also iptables-nft and ufw); one JSON line per table. The tables of
# the Proxmox firewall are skipped (Vigilance reads those through the API; on a node they are megabytes)
if command -v nft >/dev/null 2>&1; then
  echo "@nftok"
  nft list tables 2>/dev/null | while read -r _ fam name; do
    case "$name" in proxmox-firewall*) continue ;; esac
    printf '@nft '; nft -j list table "$fam" "$name" 2>/dev/null | tr -d '\n'; echo
  done
fi
# restart needed: reboot flag of the package system, a kernel newer than the running one, and processes
# that still use a library file that an update replaced (deleted on disk)
if [ -f /var/run/reboot-required ]; then
  echo "@reboot yes"
  [ -r /var/run/reboot-required.pkgs ] && sort -u /var/run/reboot-required.pkgs | head -20 | sed 's/^/@rebootpkg /'
fi
RUNK=$(uname -r 2>/dev/null)
NEWK=$(ls /boot/vmlinuz-* 2>/dev/null | sed 's|.*/vmlinuz-||' | sort -V | tail -n 1)
[ -n "$RUNK" ] && [ -n "$NEWK" ] && echo "@kernel $RUNK $NEWK"
for d in /proc/[0-9]*; do
  same "${d#/proc/}" || continue
  grep -qE ' /(usr|lib|lib64|opt)/[^ ]*\.so[^ ]* \(deleted\)$' "$d/maps" 2>/dev/null \
    && echo "@stale ${d#/proc/} $(cat "$d/comm" 2>/dev/null)"
done
# automatic security updates: package installed, apt switches it on (Unattended-Upgrade "1"), file of Vigilance
if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed'; then
  echo "@unattended installed"
else
  echo "@unattended missing"
fi
echo "@unattended periodic $(apt-config dump 2>/dev/null | sed -n 's/^APT::Periodic::Unattended-Upgrade "\(.*\)";/\1/p' | tail -n 1)"
[ -f /etc/apt/apt.conf.d/52vigilance-auto-upgrades ] && echo "@unattended vigilance yes"
# Docker: images on the host and which of them a running container uses (read-only; needs access to the socket)
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  echo "@dockerok"
  docker ps --no-trunc --format '{{.Image}}' 2>/dev/null | sort -u | sed 's/^/@dused /'
  docker image ls --no-trunc --format '@dimg {{.Repository}}	{{.Tag}}	{{.ID}}	{{.CreatedAt}}' 2>/dev/null
fi
# SSH server login settings as sshd itself resolves them (needs root for the host keys); never keys or users
SSHD=$(command -v sshd 2>/dev/null || { [ -x /usr/sbin/sshd ] && echo /usr/sbin/sshd; })
if [ -n "$SSHD" ]; then
  "$SSHD" -T 2>/dev/null | awk '$1 ~ /^(passwordauthentication|permitrootlogin|kbdinteractiveauthentication|permitemptypasswords|usepam)$/ {print "@sshd " $1 " " $2}'
  [ -f /etc/ssh/sshd_config.d/00-vigilance.conf ] && echo "@sshd vigilance yes"
fi
# Zoraxy reverse proxy: routes and access rules only (never credentials), one JSON line
ZD=$(docker inspect zoraxy --format '{{range .Mounts}}{{if eq .Destination "/opt/zoraxy/config"}}{{.Source}}{{end}}{{end}}' 2>/dev/null)
for d in $ZD /opt/zoraxy/config; do
  [ -d "$d/conf/proxy" ] && command -v python3 >/dev/null 2>&1 || continue
  python3 - "$d" <<'ZORAXY_PY'
import glob, json, os, sys
d = sys.argv[1]
routes, filters = [], {}
for f in sorted(glob.glob(os.path.join(d, "conf/proxy/*.config"))):
    try:
        c = json.load(open(f))
    except Exception:
        continue
    a = c.get("AuthenticationProvider") or {}
    routes.append({"domain": c.get("RootOrMatchingDomain"), "aliases": c.get("MatchingDomainAlias") or [],
                   "disabled": bool(c.get("Disabled")), "filter": c.get("AccessFilterUUID") or "default",
                   "origins": [o.get("OriginIpOrDomain") for o in c.get("ActiveOrigins") or []],
                   "auth": a.get("AuthMethod", 0), "vdirs": len(c.get("VirtualDirectories") or [])})
for f in glob.glob(os.path.join(d, "conf/access/*.json")):
    try:
        c = json.load(open(f))
    except Exception:
        continue
    filters[c.get("ID")] = {"name": c.get("Name"), "wl": bool(c.get("WhitelistEnabled")),
                            "wl_cc": sorted(c.get("WhiteListCountryCode") or {}), "wl_ip": sorted(c.get("WhiteListIP") or {}),
                            "bl": bool(c.get("BlacklistEnabled")), "bl_cc": sorted(c.get("BlackListContryCode") or {}),
                            "bl_ip": sorted(c.get("BlackListIP") or {})}
print("@zoraxy " + json.dumps({"routes": routes, "filters": filters}))
ZORAXY_PY
  break
done
