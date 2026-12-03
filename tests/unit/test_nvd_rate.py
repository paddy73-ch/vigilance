"""NVD rate limit: shared pacing, a 429 is waited out and the same page asked again."""
import httpx
import pytest

from vigilance.cve import nvd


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
