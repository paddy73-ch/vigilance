"""Match discovered tools against stored advisories and maintain the finding lifecycle.

* Direct sources (OSV, GHSA) already evaluated the exact package version
  server-side; their query results are turned into findings as they are.
* Range-based sources (NVD, Debian/Ubuntu trackers) are matched locally, on
  exact package names only (source package first, then binary name).
* Binary packages built from the same source (e.g. util-linux -> mount,
  bsdutils, libblkid1, ...) share their advisories. One finding is recorded
  per host and source package, on a representative tool; the other binary
  packages are listed in ``match_details["binaries"]``.
* Findings that no longer match are set to ``fixed`` (with ``resolved_at``)
  instead of being deleted — but only for sources that synced successfully in
  this run, so a failed sync never marks everything as fixed.
"""

import fnmatch
import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime
from types import SimpleNamespace
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vigilance.cve.matcher import _extract_package_from_cpe, match_tool_against_cves
from vigilance.cve.advisories import same_vulnerability, vuln_key
from vigilance.cve.platforms import not_for_host, restriction_map
from vigilance.database.models import CVEEntry, DiscoveredTool, Suppression, VulnerabilityFinding

logger = logging.getLogger(__name__)

DIRECT_SOURCES = ("osv", "ghsa")


@dataclass
class DirectMatches:
    """Query results of a direct source: key function + {query key: advisory ids}."""
    key_for: Callable[[DiscoveredTool], Optional[tuple]]
    matches: Dict[tuple, Set[str]]


@dataclass
class MatchStats:
    new: int = 0
    reopened: int = 0
    fixed: int = 0
    open_total: int = 0
    new_findings: List[VulnerabilityFinding] = field(default_factory=list)


def _range_repo_names(cve: CVEEntry) -> Set[str]:
    names = set()
    try:
        ranges = json.loads(cve.affected_ranges or "[]")
    except json.JSONDecodeError:
        return names
    for r in ranges:
        repo = (r.get("repo") or "").lower()
        if not repo:
            continue
        if repo.startswith("cpe:"):
            repo = _extract_package_from_cpe(repo)
        names.add(repo)
    return names


def fixed_version_for(cve: CVEEntry, ecosystem: Optional[str], package: str) -> Optional[str]:
    """Pick the fix version for this ecosystem/package from the stored ranges."""
    try:
        ranges = json.loads(cve.affected_ranges or "[]")
    except json.JSONDecodeError:
        return None
    fixed = None
    for r in ranges:
        if (r.get("repo") or "").lower() != package.lower():
            continue
        if ecosystem and r.get("ecosystem") and r["ecosystem"] != ecosystem:
            continue
        if r.get("fixed"):
            fixed = r["fixed"]
    return fixed


def group_by_source_package(tools: Sequence[DiscoveredTool]) -> List[Tuple[DiscoveredTool, List[str]]]:
    """Return (representative tool, binary package names) per host + source package/version."""
    groups: Dict[tuple, List[DiscoveredTool]] = {}
    for tool in tools:
        if tool.source_name:
            key = (tool.inventory_id, tool.package_manager, tool.source_name,
                   tool.source_version or tool.detected_version)
        else:
            key = (tool.inventory_id, tool.source_type, tool.tool_name, tool.id)
        groups.setdefault(key, []).append(tool)
    result = []
    for members in groups.values():
        members.sort(key=lambda t: (t.tool_name != t.source_name, t.tool_name))
        result.append((members[0], sorted(t.tool_name for t in members)))
    return result


def urgency_for(cve: CVEEntry, ecosystem: Optional[str], package: str) -> Optional[str]:
    """Distribution urgency (Debian: unimportant/low/medium/high/not yet assigned) from the raw OSV record."""
    try:
        raw = json.loads(cve.raw_data or "{}")
    except json.JSONDecodeError:
        return None
    for affected in raw.get("affected", []) or []:
        pkg = affected.get("package") or {}
        if pkg.get("name") == package and (not ecosystem or pkg.get("ecosystem") == ecosystem):
            return (affected.get("ecosystem_specific") or {}).get("urgency")
    return None


def _suppressed(suppressions: Sequence[Suppression], cve: CVEEntry, tool: DiscoveredTool, now: datetime,
                upstream_of: Optional[Dict[str, Optional[str]]] = None) -> bool:
    for s in suppressions:
        # An exception for DEBIAN-CVE-2026-1 also covers DSA-… for the same CVE, and the other way round
        if not same_vulnerability(s.cve_id, cve.cve_id, cve.upstream_ids, (upstream_of or {}).get(s.cve_id)):
            continue
        if s.expires_at and s.expires_at < now:
            continue
        if s.tool_name_pattern and not fnmatch.fnmatch(tool.tool_name, s.tool_name_pattern):
            continue
        if s.inventory_id and s.inventory_id != tool.inventory_id:
            continue
        return True
    return False


# sources that only know upstream versions, and package managers whose packages get distro backports
UPSTREAM_ONLY_SOURCES = ("nvd",)
DISTRO_MANAGERS = ("dpkg", "apk")
DISTRO_ECOSYSTEMS = ("Debian", "Ubuntu", "Alpine")

HIDEABLE = ("open", "suppressed", "unknown_version", "not_affected")

# Packages built from Debian's kernel source "linux" that contain no kernel: header files for compiling
# (linux-libc-dev comes with gcc / build-essential), build scripts and the kernel source. Debian files every
# kernel CVE under the source "linux", but a kernel flaw affects the running kernel, not these files.
_HEADER_ONLY = re.compile(r"^(linux-libc-dev|linux-headers-.+|linux-kbuild-.+|linux-source(-.+)?)(:[a-z0-9]+)?$")


def kernel_headers_only(tool: DiscoveredTool, details: dict) -> bool:
    """All installed binaries of the source package "linux" on this host are headers / build files."""
    if (tool.source_name or "") != "linux":
        return False
    names = details.get("binaries") or [tool.tool_name]
    return bool(names) and all(_HEADER_ONLY.match(n or "") for n in names)


def _hide(finding: VulnerabilityFinding) -> None:
    """Hide a finding while its source is switched off; the previous status is kept to restore it."""
    details = json.loads(finding.match_details or "{}")
    details["status_before_off"] = finding.status
    finding.match_details = json.dumps(details)
    finding.status = "source_off"


async def set_source_findings_hidden(db: AsyncSession, source: str, hidden: bool) -> int:
    """Switch a CVE source off (hide its findings) or on (restore them). Returns how many changed.
    Does not commit."""
    rows = (await db.execute(
        select(VulnerabilityFinding).join(CVEEntry, CVEEntry.id == VulnerabilityFinding.cve_entry_id)
        .where(CVEEntry.source == source,
               VulnerabilityFinding.status.in_(HIDEABLE) if hidden else VulnerabilityFinding.status == "source_off")
    )).scalars().all()
    for f in rows:
        if hidden:
            _hide(f)
        else:
            details = json.loads(f.match_details or "{}")
            f.status = details.pop("status_before_off", "open")
            f.match_details = json.dumps(details)
    await db.flush()
    return len(rows)


async def match_findings(
    db: AsyncSession,
    tools: Iterable[DiscoveredTool],
    direct: Dict[str, DirectMatches],
    active_sources: Set[str],
    scan_run_id: Optional[int] = None,
    disabled_sources: Optional[Set[str]] = None,
) -> MatchStats:
    """Create/update findings for all tools. Does not commit."""
    now = datetime.utcnow()
    stats = MatchStats()
    tools = list(tools)

    off = disabled_sources or set()
    cves = all_cves = (await db.execute(select(CVEEntry))).scalars().all()
    off_ids = {c.id for c in cves if c.source in off}
    cves = [c for c in cves if c.source not in off]  # switched off in the UI: neither matched nor closed
    by_cve_id = {c.cve_id: c for c in cves}
    by_name: Dict[str, List[CVEEntry]] = {}
    for cve in cves:
        if cve.source in DIRECT_SOURCES:
            continue
        for name in _range_repo_names(cve):
            by_name.setdefault(name, []).append(cve)

    # Advisories restricted to other operating systems (Go "goos"); a GHSA record inherits the
    # restriction of the GO-… record for the same CVE
    os_restrictions = restriction_map(cves, lambda c: vuln_key(c.cve_id, c.upstream_ids) or c.cve_id)

    suppressions = (await db.execute(select(Suppression))).scalars().all()
    upstream_of = {c.cve_id: c.upstream_ids for c in all_cves}
    existing: Dict[Tuple[int, int], VulnerabilityFinding] = {
        (f.discovered_tool_id, f.cve_entry_id): f
        for f in (await db.execute(select(VulnerabilityFinding))).scalars().all()
    }
    seen: Set[Tuple[int, int]] = set()

    def record(tool: DiscoveredTool, cve: CVEEntry, fixed: Optional[str], details: dict):
        key = (tool.id, cve.id)
        if key in seen:
            return
        seen.add(key)
        status = "suppressed" if _suppressed(suppressions, cve, tool, now, upstream_of) else "open"
        systems = os_restrictions.get((vuln_key(cve.cve_id, cve.upstream_ids) or cve.cve_id, details.get("package")))
        if not_for_host(systems):
            status = "not_affected"  # e.g. FreeBSD only; the hosts run Linux
            details = {**details, "goos": sorted(systems)}
        elif kernel_headers_only(tool, details):
            status = "not_affected"  # kernel CVE on linux-libc-dev: no kernel in the package
            details = {**details, "headers_only": True}
        elif cve.source in UPSTREAM_ONLY_SOURCES and distro_covered(tool):
            # NVD compares upstream versions; Debian/Alpine backport fixes without changing them
            # (curl 8.14.1-2+deb13u7 carries fixes NVD lists as "fixed in 8.19.0"). For such packages
            # OSV already answers with the distribution's own data, so NVD only adds noise.
            status = "not_affected"
            details = {**details, "distro_data": True}
        finding = existing.get(key)
        if finding is None:
            finding = VulnerabilityFinding(
                discovered_tool_id=tool.id,
                cve_entry_id=cve.id,
                status=status,
                matched_version=tool.detected_version,
                fixed_version=fixed,
                match_details=json.dumps(details),
                fix_available=bool(fixed),
                urgency=details.get("urgency"),
                first_seen_at=now,
                last_seen_at=now,
                scan_run_id=scan_run_id,
            )
            db.add(finding)
            existing[key] = finding
            if status == "open":
                stats.new += 1
                finding.tool = tool
                finding.cve = cve
                stats.new_findings.append(finding)
            return
        if finding.status == "fixed" and status == "open":
            stats.reopened += 1
        finding.status = status
        finding.resolved_at = None
        finding.matched_version = tool.detected_version
        finding.fixed_version = fixed
        finding.match_details = json.dumps(details)
        finding.fix_available = bool(fixed)
        finding.urgency = details.get("urgency")
        finding.last_seen_at = now
        if scan_run_id:
            finding.scan_run_id = scan_run_id

    from vigilance.cve.osv import tool_query_key
    from vigilance.cve.sync import _source_enabled
    osv_on = _source_enabled("osv")

    def distro_covered(tool: DiscoveredTool) -> bool:
        """The distribution's own data answers for this package: OSV is on and queries it in a
        Debian/Ubuntu/Alpine ecosystem (not for vendor packages, which OSV checks as Go modules)."""
        if not osv_on or (tool.package_manager or "").lower() not in DISTRO_MANAGERS:
            return False
        key = tool_query_key(tool)
        return bool(key) and key[0].split(":")[0] in DISTRO_ECOSYSTEMS

    for tool, binaries in group_by_source_package(tools):
        extra = {"binaries": binaries} if len(binaries) > 1 else {}
        # 1. Direct sources: the advisory database already evaluated this exact version
        for source, dm in direct.items():
            qkey = dm.key_for(tool)
            if not qkey:
                continue
            for advisory_id in dm.matches.get(qkey, ()):
                cve = by_cve_id.get(advisory_id)
                if not cve:
                    continue
                ecosystem, package, version = qkey
                fixed = fixed_version_for(cve, ecosystem, package)
                record(tool, cve, fixed, {
                    "source": source, "ecosystem": ecosystem, "package": package, "version": version,
                    "fix_available": bool(fixed), "urgency": urgency_for(cve, ecosystem, package), **extra,
                })

        # 2. Range-based sources: exact name match, source package before binary name
        candidates = []
        if tool.source_name:
            candidates.append((tool.source_name, tool.source_version or tool.detected_version))
        if tool.tool_name and tool.tool_name != tool.source_name:
            candidates.append((tool.tool_name, tool.detected_version))
        for name, version in candidates:
            if not version:
                continue
            proxy = SimpleNamespace(
                tool_name=name,
                detected_version=version,
                cpe_name=tool.cpe_name,
                package_manager=tool.package_manager,
            )
            for cve in by_name.get(name.lower(), ()):
                match = match_tool_against_cves(proxy, cve)
                if match.affected:
                    details = dict(match.details or {})
                    details.update({"source": cve.source, "package": name, "version": version,
                                    "fix_available": bool(match.fixed_version), **extra})
                    record(tool, cve, match.fixed_version, details)

    # 3. Lifecycle: no longer matching -> fixed (only for sources that synced successfully)
    source_of = {c.id: c.source for c in cves}
    for key, finding in existing.items():
        if finding.cve_entry_id in off_ids:
            if finding.status in HIDEABLE:
                _hide(finding)
            continue
        if key in seen or finding.status not in ("open", "suppressed", "unknown_version", "not_affected", "source_off"):
            continue
        if source_of.get(finding.cve_entry_id) not in active_sources:
            continue
        finding.status = "fixed"
        finding.resolved_at = now
        stats.fixed += 1

    stats.open_total = sum(1 for f in existing.values() if f.status == "open")
    await db.flush()
    logger.info(
        "Matching: %d new, %d reopened, %d fixed, %d open in total",
        stats.new, stats.reopened, stats.fixed, stats.open_total,
    )
    return stats
