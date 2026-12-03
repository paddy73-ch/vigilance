"""NVD rate limit: shared pacing, a 429 is waited out and the same page asked again."""
import httpx
import pytest

from vigilance.cve import nvd
from tests.unit.test_views import client  # noqa: F401  (fixture)


@pytest.fixture
def no_sleep(monkeypatch):
    slept = []

    async def fake_sleep(s):
        slept.append(s)
    monkeypatch.setattr(nvd.asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(nvd, "_last_request", 0.0)
    return slept


def test_backoff_uses_retry_after_and_caps():
    r = httpx.Response(429, headers={"Retry-After": "7"})
    assert nvd.backoff_seconds(r, 0) == 7.0
    assert nvd.backoff_seconds(httpx.Response(429, headers={"Retry-After": "9999"}), 0) == 120.0
    assert nvd.backoff_seconds(httpx.Response(429), 0) == 30.0 and nvd.backoff_seconds(httpx.Response(403), 5) == 120.0


@pytest.mark.asyncio
async def test_throttle_spaces_requests_without_key(no_sleep, monkeypatch):
    monkeypatch.setattr(nvd.settings, "nvd_api_key", "", raising=False)
    await nvd.throttle()
    await nvd.throttle()
    assert no_sleep and no_sleep[-1] > 5.0  # second request waits ~6 s


@pytest.mark.asyncio
async def test_429_retries_same_page(no_sleep, monkeypatch):
    monkeypatch.setattr(nvd.settings, "nvd_api_key", "", raising=False)
    calls = []

    def handler(request):
        calls.append(request.url.params["startIndex"])
        if len(calls) == 1:
            return httpx.Response(429, headers={"Retry-After": "3"})
        return httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})
    c = nvd.NVDClient()
    c.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        assert await c.fetch_recent_cves(30) == []
    finally:
        await c.close()
    assert calls == ["0", "0"] and 3.0 in no_sleep


@pytest.mark.asyncio
async def test_nvd_key_from_ui(client, monkeypatch):
    from tests.unit.test_views import AUTH
    from vigilance.core import runtime_settings as rs
    monkeypatch.setattr(nvd.settings, "nvd_api_key", "env-key-0000000000000000", raising=False)
    monkeypatch.setattr(rs, "_env_nvd_key", None)
    monkeypatch.setattr(rs, "nvd_key_origin", "env")
    monkeypatch.setattr(nvd, "KEY_REJECTED", True)
    verdicts = iter(["rejected", "ok"])

    async def fake_check(key):
        return next(verdicts)
    monkeypatch.setattr(nvd, "check_key", fake_check)
    good = "1234abcd-1234-abcd-1234-1234abcd5678"
    assert (await client.put("/api/cve-sources/nvd/key", json={"api_key": "x"}, headers=AUTH)).status_code == 400
    r = await client.put("/api/cve-sources/nvd/key", json={"api_key": good}, headers=AUTH)
    assert r.status_code == 400 and "lehnt" in r.json()["detail"] and nvd.settings.nvd_api_key != good
    r = await client.put("/api/cve-sources/nvd/key", json={"api_key": good}, headers=AUTH)
    assert r.status_code == 200 and r.json()["origin"] == "ui" and not r.json()["rejected"]
    assert nvd.settings.nvd_api_key == good and good not in r.text
    got = await client.get("/api/cve-sources/nvd/key")
    assert got.json()["set"] and good not in got.text
    r = await client.delete("/api/cve-sources/nvd/key", headers=AUTH)
    assert r.json()["origin"] == "env" and nvd.settings.nvd_api_key == "env-key-0000000000000000"
    assert (await client.put("/api/cve-sources/nvd/key", json={"api_key": good})).status_code in (401, 403)


@pytest.mark.asyncio
async def test_keep_filters_page_by_page(no_sleep, monkeypatch):
    monkeypatch.setattr(nvd.settings, "nvd_api_key", "", raising=False)

    def item(i):
        return {"cve": {"id": f"CVE-2026-{i:04d}", "published": "2026-01-01T00:00:00.000",
                        "lastModified": "2026-01-02T00:00:00.000",
                        "descriptions": [{"lang": "en", "value": "x"}]}}

    def handler(request):
        start = int(request.url.params["startIndex"])
        return httpx.Response(200, json={"totalResults": 4000,
                                         "vulnerabilities": [item(start + i) for i in range(3)]})
    c = nvd.NVDClient()
    c.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        kept = await c.fetch_recent_cves(30, keep=lambda cve: cve.cve_id.endswith("0001"))
    finally:
        await c.close()
    assert [k.cve_id for k in kept] == ["CVE-2026-0001"]
