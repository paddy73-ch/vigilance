"""Read-only check of what removing obsolete packages would affect.

After a Debian release upgrade, libraries of the old release often stay installed next to
their successors (libapt-pkg6.0 next to libapt-pkg7.0). Vigilance suggests removing them.
Before the user does that, the scan collects per package on the host:

* what `apt-get -s purge <package>` would remove (simulation only),
* running processes that still have a library of the package mapped,
* ELF files under /usr/local and /opt (not managed by dpkg) that reference one of its sonames,
* whether the installed version is still in a package source (otherwise it cannot be reinstalled).

The shell part lives in removal_check.sh; nothing is changed on the host.
"""

import json
import logging
import re
import shlex
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from vigilance.cve.matcher import compare_debian_versions
from vigilance.discovery.packages import PackageInfo
from vigilance.discovery.ssh import get_ssh_pool

logger = logging.getLogger(__name__)

SCRIPT = (Path(__file__).parent / "removal_check.sh").read_text()
_PKG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+.\-]+(:[a-z0-9]+)?$")
CHECK_TIMEOUT = 120


def _newest(versions: Iterable[str]) -> Optional[str]:
    best = None
    for v in versions:
        try:
            if best is None or compare_debian_versions(v, best) > 0:
                best = v
        except ValueError:
            best = best or v
    return best


def obsolete_binaries(packages: List[PackageInfo]) -> List[str]:
    """Binary packages whose source package is also installed in a newer version.

    Same rule as the UI (views.obsolete_keys): per source package, every version but
    the newest is obsolete.
    """
    by_source: Dict[str, Dict[str, List[str]]] = defaultdict(lambda: defaultdict(list))
    for p in packages:
        if p.manager != "dpkg" or not p.source_version:
            continue
        by_source[p.source_name][p.source_version].append(p.name)
    result = []
    for versions in by_source.values():
        if len(versions) < 2:
            continue
        newest = _newest(versions)
        for ver, names in versions.items():
            if ver != newest:
                result.extend(names)
    return sorted(set(n for n in result if _PKG_NAME_RE.match(n)))


def parse_header(output: str) -> dict:
    """Host-wide facts printed before the first package: run as root? running kernel."""
    header = {"root": True, "kernel": None}
    for line in output.splitlines():
        if line.startswith("##PKG "):
            break
        if line.strip() == "##NOROOT":
            header["root"] = False
        elif line.startswith("##KERNEL "):
            header["kernel"] = line[9:].strip() or None
    return header


def parse_check_output(output: str, packages: List[str]) -> Dict[str, dict]:
    """Parse removal_check.sh output into {package: {would_remove, in_use, external, error}}."""
    def empty():
        return {"would_remove": [], "in_use": [], "external": [], "error": None, "reinstallable": None, "libraries": None}
    result = {p: empty() for p in packages}
    current = None
    for line in output.splitlines():
        if line.startswith("##PKG "):
            current = result.setdefault(line[6:].strip(), empty())
        elif current is None:
            continue
        elif line.startswith("##SIM "):
            parts = line.split()
            if len(parts) >= 3 and parts[2] not in current["would_remove"]:
                current["would_remove"].append(parts[2])
        elif line.startswith("##SIMERR"):
            current["error"] = line[8:].strip() or "Simulation fehlgeschlagen"
        elif line.startswith("##USE "):
            pid, _, cmd = line[6:].strip().partition(" ")
            if pid.isdigit():
                current["in_use"].append({"pid": int(pid), "command": cmd.strip()})
        elif line.startswith("##EXT "):
            current["external"].append(line[6:].strip())
        elif line.startswith("##LIBS "):
            n = line[7:].strip()
            current["libraries"] = int(n) if n.isdigit() else None
        elif line.startswith("##AVAIL "):
            current["reinstallable"] = line[8:].strip() == "yes"
    return result


async def check_removal(host: str, port: int, user: str, key_path: str, known_hosts: str,
                        packages: List[str]) -> dict:
    """Run the check on one host. Returns the JSON-serialisable result stored on the inventory."""
    checked_at = datetime.utcnow().isoformat() + "Z"
    if not packages:
        return {"checked_at": checked_at, "packages": {}}
    pool = get_ssh_pool()
    client = pool.get_client(host, port, user, key_path, known_hosts, CHECK_TIMEOUT)
    # The script is passed inline as a heredoc, so nothing is written to the host
    command = f"sh -s -- {' '.join(shlex.quote(p) for p in packages)} <<'VIGILANCE_EOF'\n{SCRIPT}\nVIGILANCE_EOF"
    res = client.run_command(command, timeout=CHECK_TIMEOUT)
    if not res.stdout and not res.success:
        logger.warning("Removal check on %s failed: %s", host, res.stderr)
        return {"checked_at": checked_at, "packages": {}, "error": (res.stderr or "Prüfung fehlgeschlagen")[:300]}
    return {"checked_at": checked_at, **parse_header(res.stdout), "packages": parse_check_output(res.stdout, packages)}


def dumps(result: dict) -> str:
    return json.dumps(result, separators=(",", ":"))


# ---------------------------------------------------------------- upgrade availability
#
# Which newer versions the host's configured package sources offer. As root (containers), every
# scan refreshes the package lists first: a security update
# published since the last `apt update` would otherwise count as "not in the package sources", and
# "Vorschläge umsetzen" would plan nothing although the fix is there (ffmpeg, DSA-6684; libde265,
# DSA-6685). Only the lists change, no package. Only in containers (refresh=True) and only as root:
# the Proxmox host (unprivileged scan user) and VMs keep their lists as they are. The age of the
# lists is reported with the result.
REFRESH_TIMEOUT = 90  # seconds for `apt-get update`, added to CHECK_TIMEOUT
UPGRADE_SCRIPT = r"""LC_ALL=C; export LC_ALL
# Age of the package lists: newest change time (ctime) of the list files. apt sets their mtime to
# the server's date, and pkgcache.bin is also rebuilt after any install or removal, so neither says
# when the lists were fetched. A list the server did not change is not rewritten; the age shown is
# then the last change, which can be older than the last `apt update` (never younger).
lists_age() {
  t=$(find /var/lib/apt/lists -maxdepth 1 -type f ! -name lock -printf '%C@\n' 2>/dev/null | sort -n | tail -1 | cut -d. -f1)
  [ -n "$t" ] || t=$(stat -c %Y /var/cache/apt/pkgcache.bin 2>/dev/null)
}
lists_age
if [ "${REFRESH:-0}" = 1 ] && [ "$(id -u)" = 0 ]; then
  # waits for a running apt (unattended-upgrades) instead of failing on its lock
  if timeout __TIMEOUT__ apt-get update -qq -o DPkg::Lock::Timeout=30 >/dev/null 2>&1; then
    echo "##REFRESHED"
    t=$(date +%s)  # fetched now, even if no list changed on the server
  else
    echo "##REFRESH_FAILED"
    lists_age
  fi
fi
[ -n "$t" ] && echo "##LISTS $t"
""".replace("__TIMEOUT__", str(REFRESH_TIMEOUT)) + r"""
apt list --upgradable 2>/dev/null | awk '/upgradable from/ { split($1, a, "/"); print "##UPG " a[1] " " $2 }'
# Where each installed version comes from (package sources listed under *** in apt-cache policy),
# and whether Debian/Ubuntu also offer the package (any version from a debian.org/ubuntu.com source)
apt-cache policy $(dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' 2>/dev/null | awk '$1 ~ /^[ih]i/ {print $2}') 2>/dev/null | awk '
  /^[^ ].*:$/ { pkg = substr($0, 1, length($0) - 1); inst = 0; distro = 0; next }
  /^        -?[0-9]+ / && $2 ~ /(debian\.org|ubuntu\.com)/ && !distro { print "##DISTRO " pkg; distro = 1 }
  /^ \*\*\* / { inst = 1; next }
  inst && /^        -?[0-9]+ / { if ($2 != "/var/lib/dpkg/status") print "##ORIGIN " pkg " " $2; next }
  inst && /^     [^ ]/ { inst = 0 }'
"""


def parse_upgrade_output(output: str) -> dict:
    lists_at = None
    candidates = {}
    origins: dict = {}
    distro = set()
    refreshed = None  # True/False: the scan ran `apt-get update` (succeeded/failed); None: not needed or no root
    for line in output.splitlines():
        if line.startswith("##REFRESHED"):
            refreshed = True
        elif line.startswith("##REFRESH_FAILED"):
            refreshed = False
        elif line.startswith("##LISTS "):
            ts = line[8:].strip()
            if ts.isdigit():
                lists_at = datetime.utcfromtimestamp(int(ts)).isoformat() + "Z"
        elif line.startswith("##UPG "):
            parts = line.split()
            if len(parts) >= 3:
                candidates[parts[1]] = parts[2]
        elif line.startswith("##DISTRO "):
            distro.add(line[9:].strip())
        elif line.startswith("##ORIGIN "):
            parts = line.split()
            if len(parts) >= 3 and parts[2] not in origins.setdefault(parts[1], []):
                origins[parts[1]].append(parts[2])
    # Only kept for packages installed from somewhere else (e.g. Proxmox builds of Debian packages)
    return {"lists_at": lists_at, "refreshed": refreshed, "candidates": candidates, "origins": origins,
            "distro_also": sorted(p for p in distro if p in origins
                                  and not any(re.search(r"(debian\.org|ubuntu\.com)", u) for u in origins[p]))}


async def check_upgrades(host: str, port: int, user: str, key_path: str, known_hosts: str,
                         refresh: bool = False) -> Optional[dict]:
    """refresh: update stale package lists first (containers only, see UPGRADE_SCRIPT)."""
    pool = get_ssh_pool()
    timeout = CHECK_TIMEOUT + (REFRESH_TIMEOUT if refresh else 0)
    client = pool.get_client(host, port, user, key_path, known_hosts, timeout)
    env = "REFRESH=1 " if refresh else ""
    res = client.run_command(f"{env}sh -s <<'VIGILANCE_EOF'\n{UPGRADE_SCRIPT}\nVIGILANCE_EOF", timeout=timeout)
    if not res.stdout and not res.success:
        logger.warning("Upgrade check on %s failed: %s", host, res.stderr)
        return None
    return {"checked_at": datetime.utcnow().isoformat() + "Z", **parse_upgrade_output(res.stdout)}


# ---------------------------------------------------------------- kernel packages in containers
#
# An LXC container always runs the host's kernel; kernel images installed inside are never
# loaded (they usually arrive as a dependency, e.g. the "wireguard" package pulls in a kernel
# that provides wireguard-modules). The check lists them (installed and "rc" remnants) and
# simulates removing them together with what then becomes unused (purge --autoremove).
KERNEL_SCRIPT = r"""LC_ALL=C; export LC_ALL
pk=$(dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' 'linux-image*' 'linux-headers*' 'linux-modules*' 2>/dev/null | awk '$1 ~ /^(ii|hi|rc|iU|iF|hU|hF)/ {print $1 " " $2}')
[ -n "$pk" ] || exit 0
echo "##KERNEL $(uname -r)"
printf '%s\n' "$pk" | while read -r s n; do echo "##KPKG $s $n"; done
names=$(printf '%s\n' "$pk" | awk '{print $2}' | tr '\n' ' ')
apt-get -s -o Debug::NoLocking=1 -o Dir::Log::Planner=/dev/null --autoremove purge $names 2>&1 \
  | awk '/^(Purg|Remv) / {print "##KSIM " $2} /^E:/ {print "##KERR " $0}'
"""
# What removing kernels may take along without that being a surprise
KERNEL_RELATED = re.compile(
    r"^(linux-(image|headers|modules|kbuild|compiler|support|base)|firmware-|initramfs-tools|klibc-utils|libklibc"
    r"|dracut|amd64-microcode|intel-microcode|busybox$)"  # busybox: pulled in by initramfs-tools
)


def parse_kernel_output(output: str) -> Optional[dict]:
    packages, would_remove, error, running = [], [], None, None
    for line in output.splitlines():
        if line.startswith("##KPKG "):
            parts = line.split()
            if len(parts) >= 3:
                packages.append({"status": parts[1], "name": parts[2]})
        elif line.startswith("##KSIM "):
            name = line[7:].strip()
            if name and name not in would_remove:
                would_remove.append(name)
        elif line.startswith("##KERR"):
            error = line[6:].strip()
        elif line.startswith("##KERNEL "):
            running = line[9:].strip()
    if not packages:
        return None
    return {"packages": packages, "would_remove": would_remove, "running_kernel": running, "error": error,
            "extra": [p for p in would_remove if not KERNEL_RELATED.match(p)]}


async def check_kernels(host: str, port: int, user: str, key_path: str, known_hosts: str) -> Optional[dict]:
    pool = get_ssh_pool()
    client = pool.get_client(host, port, user, key_path, known_hosts, CHECK_TIMEOUT)
    res = client.run_command(f"sh -s <<'VIGILANCE_EOF'\n{KERNEL_SCRIPT}\nVIGILANCE_EOF", timeout=CHECK_TIMEOUT)
    return parse_kernel_output(res.stdout or "")


# ---------------------------------------------------------------- compilers and build tools
#
# gcc, build-essential, dkms … are no standard part of Proxmox or of a container template. They are
# needed to compile something on the host or to build DKMS modules after a kernel update, which
# Vigilance cannot tell; the UI asks the user. The check lists them, the DKMS modules, and simulates
# removing them together with what then becomes unused (purge --autoremove). Header packages of
# kernels that are no longer installed (old proxmox-headers-*) are listed separately: they are of no
# use either way.
BUILD_ROOTS = ("build-essential", "gcc", "g++", "clang", "dkms")
BUILD_SCRIPT = r"""LC_ALL=C; export LC_ALL
roots=""
for p in __ROOTS__; do
  s=$(dpkg-query -W -f='${db:Status-Abbrev}' "$p" 2>/dev/null)
  case "$s" in ii*|hi*) roots="$roots $p"; echo "##BROOT $p";; esac
done
# Versioned compilers without their meta package (e.g. only gcc-14, as a build dependency installed by a
# setup script); skipped when the meta package (gcc, g++, clang) is a root already
for p in $(dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' 'gcc-[0-9]*' 'g++-[0-9]*' 'clang-[0-9]*' 2>/dev/null \
    | awk '$1 ~ /^(ii|hi)/ && $2 ~ /^(gcc|g\+\+|clang)-[0-9]+$/ {print $2}'); do
  case " $roots " in *" ${p%-*} "*) continue;; esac
  roots="$roots $p"; echo "##BROOT $p"
done
old="__OLD__"
for p in $old; do echo "##BOLD $p"; done
[ -n "$roots$old" ] || exit 0
if command -v dkms >/dev/null 2>&1; then dkms status 2>/dev/null | sed 's/^/##BDKMS /'; fi
if [ -n "$old" ]; then
  apt-get -s -o Debug::NoLocking=1 -o Dir::Log::Planner=/dev/null purge $old 2>&1 \
    | awk '/^(Purg|Remv) / {print "##BOSIM " $2} /^E:/ {print "##BOERR " $0}'
fi
if [ -n "$roots" ]; then
  apt-get -s -o Debug::NoLocking=1 -o Dir::Log::Planner=/dev/null --autoremove purge $roots $old 2>&1 \
    | awk '/^(Purg|Remv) / {print "##BSIM " $2} /^E:/ {print "##BERR " $0}'
  apt-get -s -o Debug::NoLocking=1 -o Dir::Log::Planner=/dev/null purge $roots $old 2>&1 \
    | awk '/^(Purg|Remv) / {print "##BPSIM " $2}'
fi
"""
# What removing the build tools may take along without that being a surprise
BUILD_RELATED = re.compile(
    r"^(build-essential|dkms|gcc|g\+\+|cpp|clang|llvm|lld|libclang|libllvm|make|patch|dpkg-dev|libdpkg-perl"
    r"|binutils|libbinutils|libctf|libgprofng|libsframe|libgcc-.*-dev|libstdc\+\+-.*-dev|libc6-dev|libc-dev-bin"
    r"|linux-libc-dev|libcrypt-dev|libnsl-dev|libtirpc-dev|rpcsvc-proto|manpages-dev|lto-disabled-list"
    r"|lib(asan|lsan|tsan|ubsan|hwasan|itm|quadmath|atomic|cc1|isl|mpc|mpfr|gomp|objc)\d"
    r"|libgcc-s1-dbg|fakeroot|libfakeroot|libalgorithm-|libfile-fcntllock-perl|libjansson"
    r"|proxmox-headers|pve-headers|linux-headers|linux-kbuild|linux-compiler)"
)
_HEADER_PKG = re.compile(r"^(proxmox-headers|pve-headers|linux-headers)-(\d[\w.+~-]*)$")
_KERNEL_PKG = re.compile(r"^(proxmox-kernel|pve-kernel|linux-image)-(\d[\w.+~-]*?)(-signed)?$")


def orphan_headers(packages: List[PackageInfo]) -> List[str]:
    """Kernel header packages whose kernel is no longer installed (e.g. proxmox-headers-6.2.16-19-pve
    and the meta package proxmox-headers-6.2 after the move to kernel 7.0)."""
    names = {p.name for p in packages if p.manager == "dpkg"}
    kernels = {m.group(2) for n in names for m in [_KERNEL_PKG.match(n)] if m}
    if not kernels:
        return []  # no kernel package at all (e.g. a container): nothing to compare with
    out = []
    for n in names:
        m = _HEADER_PKG.match(n)
        if not m:
            continue
        ver = m.group(2)
        # exact (6.2.16-19-pve) or series of a meta package (6.2 → 6.2.x)
        if not any(k == ver or k.startswith(ver + ".") or k.startswith(ver + "-") for k in kernels):
            out.append(n)
    return sorted(out)


def build_script(old_headers: List[str]) -> str:
    old = " ".join(n for n in old_headers if _PKG_NAME_RE.match(n))
    return BUILD_SCRIPT.replace("__ROOTS__", " ".join(BUILD_ROOTS)).replace("__OLD__", old)


def parse_build_output(output: str) -> Optional[dict]:
    roots, old, dkms, would_remove, old_remove, plain, error = [], [], [], [], [], [], None
    for line in output.splitlines():
        tag, _, rest = line.partition(" ")
        rest = rest.strip()
        if tag == "##BROOT" and rest:
            roots.append(rest)
        elif tag == "##BOLD" and rest:
            old.append(rest)
        elif tag == "##BDKMS" and rest:
            dkms.append(rest)
        elif tag == "##BSIM" and rest and rest not in would_remove:
            would_remove.append(rest)
        elif tag == "##BPSIM" and rest and rest not in plain:
            plain.append(rest)
        elif tag == "##BOSIM" and rest and rest not in old_remove:
            old_remove.append(rest)
        elif tag in ("##BERR", "##BOERR"):
            error = rest or "Simulation fehlgeschlagen"
    if not roots and not old:
        return None
    return {"roots": roots, "old_headers": old, "dkms": dkms, "would_remove": would_remove,
            "extra": [p for p in would_remove if not BUILD_RELATED.match(p)],
            # without --autoremove: only the tools and what depends on them
            "plain_remove": plain, "plain_extra": [p for p in plain if not BUILD_RELATED.match(p)],
            "old_extra": [p for p in old_remove if p not in old], "error": error}


async def check_build_tools(host: str, port: int, user: str, key_path: str, known_hosts: str,
                            old_headers: List[str]) -> Optional[dict]:
    pool = get_ssh_pool()
    client = pool.get_client(host, port, user, key_path, known_hosts, CHECK_TIMEOUT)
    res = client.run_command(f"sh -s <<'VIGILANCE_EOF'\n{build_script(old_headers)}\nVIGILANCE_EOF",
                             timeout=CHECK_TIMEOUT)
    return parse_build_output(res.stdout or "")
