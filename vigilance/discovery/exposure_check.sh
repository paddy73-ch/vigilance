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
# firewall inside the host (nftables, also iptables-nft and ufw); one JSON line
if command -v nft >/dev/null 2>&1; then printf '@nft '; nft -j list ruleset 2>/dev/null | tr -d '\n'; echo; fi
