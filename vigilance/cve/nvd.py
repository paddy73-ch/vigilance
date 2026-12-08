import asyncio
import logging
import time
from datetime import datetime, timedelta
from typing import Callable, List, Optional
from urllib.parse import urlencode
import httpx
from tenacity import retry, retry_if_not_exception_type, stop_after_attempt, wait_exponential

from vigilance.cve.models import CVEData, AffectedRange, Reference
from vigilance.config import settings

logger = logging.getLogger(__name__)


# set when NVD rejected the configured key; shown on the sources page
KEY_REJECTED = False


class IncrementalRejected(Exception):
    """NVD refused the lastModified window (e.g. the host clock is ahead): do a full pass instead."""


class BudgetExceeded(Exception):
    """The pass used up its time budget (rate-limit waits); nothing is stored, the next run starts again."""


# NVD accepts at most 120 days between lastModStartDate and lastModEndDate
MAX_MODIFIED_WINDOW = timedelta(days=120)


def modified_window(since: datetime, now: Optional[datetime] = None) -> dict:
    """Query parameters for "changed since ``since``" (UTC, naive), a little overlap included."""
    now = now or datetime.utcnow()
    start = since - timedelta(hours=1)
    fmt = "%Y-%m-%dT%H:%M:%S.000+00:00"
    return {"lastModStartDate": start.strftime(fmt), "lastModEndDate": now.strftime(fmt)}

# NVD allows 5 requests per rolling 30 s without a key and 50 with one, and asks clients to sleep 6 s
# between requests (https://nvd.nist.gov/developers/start-here). One gate for every NVD request of this
# process (CVE sync and router firmware lookup), so they do not use up each other's budget.
KEYLESS_INTERVAL = 6.0
KEY_INTERVAL = 1.0
RATE_STATUSES = (403, 429, 503)  # NVD's firewall answers rate limits with 403 or 429
RATE_RETRIES = 5
_last_request = 0.0
_gate: Optional[asyncio.Lock] = None


def _has_key() -> bool:
    return bool(getattr(settings, "nvd_api_key", "")) and not KEY_REJECTED


async def throttle(keyless: bool = False) -> None:
    """Wait until the next NVD request is allowed."""
    global _last_request, _gate
    if _gate is None:
        _gate = asyncio.Lock()
    async with _gate:
        interval = KEY_INTERVAL if (_has_key() and not keyless) else KEYLESS_INTERVAL
        wait = interval - (time.monotonic() - _last_request)
        if wait > 0:
            await asyncio.sleep(wait)
        _last_request = time.monotonic()


async def check_key(key: str) -> str:
    """Ask NVD once with ``key``: "ok", "rejected" (NVD answers 404 for an invalid key while the same
    query without key works) or "unknown" (NVD not reachable, rate limited, or 404 either way)."""
    params = {"resultsPerPage": 1, "startIndex": 0}
    base = {"Accept": "application/json", "User-Agent": "Vigilance/1.0"}
    try:
        async with httpx.AsyncClient(timeout=30.0, trust_env=False) as client:
            await throttle()
            r = await client.get(NVDClient.BASE_URL, params=params, headers={**base, "apiKey": key})
            if r.status_code == 200:
                return "ok"
            if r.status_code != 404:
                return "unknown"
            await throttle(keyless=True)
            plain = await client.get(NVDClient.BASE_URL, params=params, headers=base)
            return "rejected" if plain.status_code == 200 else "unknown"
    except httpx.HTTPError:
        return "unknown"


def backoff_seconds(response: httpx.Response, attempt: int) -> float:
    """How long to wait after a rate-limit answer: Retry-After if given, else 30 s, 60 s, … (max 120 s)."""
    try:
        return min(max(float(response.headers.get("Retry-After", "")), 1.0), 120.0)
    except ValueError:
        return min(30.0 * (attempt + 1), 120.0)


class NVDClient:
    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(self):
        headers = {"Accept": "application/json", "User-Agent": "Vigilance/1.0"}
        api_key = settings.nvd_api_key if hasattr(settings, 'nvd_api_key') else ""
        if api_key and not KEY_REJECTED:
            headers["apiKey"] = api_key
        # NVD/Cloudflare returns misleading 404s through the container's proxy.
        self.client = httpx.AsyncClient(timeout=60.0, headers=headers, trust_env=False)

    async def close(self):
        await self.client.aclose()

    async def _fallback_json(self, params: dict) -> dict:
        url = f"{self.BASE_URL}?{urlencode(params)}"
        import json, tempfile, os
        with tempfile.NamedTemporaryFile(mode="w", delete=False) as header_file:
            header_file.write("header = Accept: application/json\n")
            header_file.write("header = User-Agent: Vigilance/1.0\n")
            if settings.nvd_api_key and not KEY_REJECTED:
                header_file.write(f"header = apiKey: {settings.nvd_api_key}\n")
            header_path = header_file.name
        try:
            proc = await asyncio.create_subprocess_exec(
                "curl", "-fsS", "-K", header_path, url,
                stdout=asyncio.subprocess.PIPE,
            )
            output, _ = await proc.communicate()
            if proc.returncode:
                raise RuntimeError(f"NVD fallback failed with curl exit {proc.returncode}")
            return json.loads(output)
        finally:
            os.unlink(header_path)

    async def _get(self, params: dict) -> httpx.Response:
        """One page, paced by the shared gate; a rate-limit answer is waited out and the same page asked again."""
        for attempt in range(RATE_RETRIES + 1):
            await throttle()
            response = await self.client.get(self.BASE_URL, params=params)
            if response.status_code not in RATE_STATUSES or attempt == RATE_RETRIES:
                return response
            wait = backoff_seconds(response, attempt)
            logger.info(f"NVD answered {response.status_code} at startIndex={params.get('startIndex')}; waiting {wait:.0f} s")
            await asyncio.sleep(wait)
        return response

    @retry(
        wait=wait_exponential(multiplier=1, min=30, max=120),
        stop=stop_after_attempt(3),
        retry=retry_if_not_exception_type((IncrementalRejected, BudgetExceeded)),
        reraise=True,
    )
    async def fetch_recent_cves(self, days: int = 30, max_pages: int = 0,
                                keep: Optional[Callable[[CVEData], bool]] = None,
                                modified_since: Optional[datetime] = None,
                                budget: Optional[float] = None) -> List[CVEData]:
        """Fetch CVEs from NVD from the last N days.
        
        Args:
            days: Number of days back to fetch (ignored if max_pages > 0, which fetches latest)
            max_pages: Maximum pages to fetch (0 = no limit, fetch all available)
            keep: filter applied page by page. A full pass is several hundred thousand CVEs; keeping all of
                them in memory before filtering exceeded the container's memory limit.
            modified_since: only CVEs NVD changed since then (usually one page instead of ~170). Raises
                IncrementalRejected if NVD refuses the window; the caller then does a full pass.
        """
        all_cves = []
        seen = 0
        start_index = 0
        results_per_page = 2000
        fallback_latest = False
        pages_fetched = 0

        # Calculate date range
        end_date = datetime.utcnow()
        start_date = end_date - timedelta(days=days)
        # NVD rejects future-dated windows when the host clock is ahead.
        # Fetch the current page instead; the API itself supplies the latest records.
        latest_only = True

        t0 = time.monotonic()
        while True:
            if max_pages and pages_fetched >= max_pages:
                break
            if budget and time.monotonic() - t0 > budget:
                raise BudgetExceeded(f"NVD: nach {time.monotonic() - t0:.0f} s und {pages_fetched} Seiten abgebrochen "
                                     "(Zeitbudget; vermutlich bremst NVD)")
            
            params = {"startIndex": start_index, "resultsPerPage": results_per_page}
            if modified_since is not None:
                params.update(modified_window(modified_since, end_date))
            elif not latest_only:
                params.update({
                    "pubStartDate": start_date.strftime("%Y-%m-%dT%H:%M:%S.000"),
                    "pubEndDate": end_date.strftime("%Y-%m-%dT%H:%M:%S.000"),
                })

            response = await self._get(params)
            if modified_since is not None and response.status_code in (400, 404):
                # not the key's fault: the window (clock ahead, too long) -> full pass by the caller
                raise IncrementalRejected(f"NVD answered {response.status_code} for the lastModified window")
            if response.status_code == 404 and "apiKey" in self.client.headers:
                # an invalid or expired key makes NVD answer 404 for everything: go on without it
                global KEY_REJECTED
                KEY_REJECTED = True
                logger.warning("NVD rejected the API key (404); continuing without key (slower rate limit)")
                headers = {k: v for k, v in self.client.headers.items() if k.lower() != "apikey"}
                await self.client.aclose()
                self.client = httpx.AsyncClient(timeout=60.0, headers=headers, trust_env=False)
                response = await self._get(params)
            if response.status_code == 404:
                if start_index == 0:
                    logger.warning("NVD returned 404; retrying latest page")
                    await throttle()
                    data = await self._fallback_json({"startIndex": 0, "resultsPerPage": results_per_page})
                    fallback_latest = True
                else:
                    logger.info(f"NVD returned 404 at startIndex={start_index}; no more results")
                    break
            else:
                response.raise_for_status()
                data = response.json()

            vulns = data.get("vulnerabilities", [])
            for vuln in vulns:
                cve = self._parse_cve(vuln)
                if cve:
                    seen += 1
                    if keep is None or keep(cve):
                        all_cves.append(cve)

            total_results = data.get("totalResults", 0)
            del data, vulns
            pages_fetched += 1
            logger.info("NVD page %d of %d done (%.0f s)", pages_fetched,
                        max(1, -(-total_results // results_per_page)), time.monotonic() - t0)
            
            if fallback_latest or latest_only:
                # For latest_only, fetch all pages (not just first one)
                if start_index + results_per_page >= total_results:
                    break
            else:
                if start_index + results_per_page >= total_results:
                    break
            
            start_index += results_per_page

        logger.info(f"Fetched {seen} CVEs from NVD ({pages_fetched} pages, "
                    f"{'changed since ' + modified_since.isoformat() if modified_since else 'full pass'}), "
                    f"kept {len(all_cves)}")
        return all_cves

    def _parse_cve(self, vuln: dict) -> Optional[CVEData]:
        try:
            cve_data = vuln.get("cve", {})
            cve_id = cve_data.get("id", "")
            if not cve_id:
                return None

            # Get description
            descriptions = cve_data.get("descriptions", [])
            description = ""
            for d in descriptions:
                if d.get("lang") == "en":
                    description = d.get("value", "")
                    break

            # Get CVSS metrics
            severity = None
            cvss_score = None
            cvss_vector = None

            metrics = cve_data.get("metrics", {})
            for metric_type in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                if metric_type in metrics:
                    metric = metrics[metric_type][0]
                    cvss = metric.get("cvssData", {})
                    cvss_score = cvss.get("baseScore")
                    cvss_vector = cvss.get("vectorString")
                    severity = metric.get("baseSeverity")
                    break

            # Parse affected configurations (CPE)
            ranges = []
            configurations = cve_data.get("configurations", [])
            for config in configurations:
                for node in config.get("nodes", []):
                    for cpe_match in node.get("cpeMatch", []):
                        if cpe_match.get("vulnerable", False):
                            ranges.append(AffectedRange(
                                type="CPE",
                                introduced=cpe_match.get("versionStartIncluding", "0"),
                                fixed=cpe_match.get("versionEndExcluding"),
                                last_affected=cpe_match.get("versionEndIncluding"),
                                repo=cpe_match.get("criteria"),
                                events=[],
                            ))

            # Parse references
            refs = []
            for ref in cve_data.get("references", []):
                refs.append(Reference(
                    url=ref.get("url", ""),
                    type=ref.get("source", "WEB"),
                ))

            published = cve_data.get("published")
            modified = cve_data.get("lastModified")

            return CVEData(
                cve_id=cve_id,
                source="nvd",
                title=None,
                description=description,
                severity=severity,
                cvss_score=cvss_score,
                cvss_vector=cvss_vector,
                affected_ranges=ranges,
                references=refs,
                published_at=self._parse_date(published) if published else None,
                modified_at=self._parse_date(modified) if modified else None,
                raw_data=cve_data,
            )
        except Exception as e:
            logger.error(f"Failed to parse NVD CVE {vuln.get('cve', {}).get('id', 'unknown')}: {e}")
            return None

    def _parse_date(self, date_str: str) -> Optional[datetime]:
        try:
            dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
            if dt.tzinfo is not None:
                dt = dt.replace(tzinfo=None)
            return dt
        except Exception:
            return None


async def sync_nvd(days: int = 30, max_pages: int = 0,
                   keep: Optional[Callable[[CVEData], bool]] = None,
                   modified_since: Optional[datetime] = None,
                   budget: Optional[float] = None) -> List[CVEData]:
    """Sync CVEs from NVD; ``keep`` filters page by page, ``modified_since`` limits the pass to changes
    (see fetch_recent_cves)."""
    client = NVDClient()
    try:
        return await client.fetch_recent_cves(days, max_pages, keep, modified_since, budget)
    finally:
        await client.close()
