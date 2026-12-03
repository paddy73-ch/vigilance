"""Limitations page (docs/LIMITATIONS.md) and the (i) notes."""
import httpx
import pytest

from vigilance.cve.tailscale import features, limitation_note
from vigilance.main import app
from vigilance.web.routes import LIMITATIONS_FILE, render_limitations


def test_limitations_file_rendered():
    assert LIMITATIONS_FILE.exists()
    html = render_limitations()
    assert "<h1>Grenzen von Vigilance</h1>" in html and "<table>" in html
    assert "<script" not in html


@pytest.mark.asyncio
async def test_limitations_page():
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        r = await c.get("/admin/limits")
    assert r.status_code == 200 and "Grenzen von Vigilance" in r.text and 'href="/admin/limits"' in r.text


def test_tailscale_note():
    assert features("Tailscale SSH Unix socket forwarding", None) == ["Tailscale SSH"]
    assert features("tailscale serve Unix backends could reach privileged sockets", None) == ["Serve"]
    assert "Laut Titel geht es um Tailscale SSH" in limitation_note("Memory exhaustion in Tailscale SSH session handling")
    # the body is ignored: a certificate bulletin that mentions Serve in passing gets the general note
    n = limitation_note("Leaked private keys for TLS intermediates", "certificates used by Serve")
    assert "Laut Titel" not in n and "sieht Vigilance nicht" in n


@pytest.mark.asyncio
async def test_legacy_cve_link_keeps_its_query():
    """Regression: /cves?cve_id=… lost the advisory on the redirect to /vulnerabilities?view=cve."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        r = await c.get("/cves?cve_id=DEBIAN-CVE-2026-1", follow_redirects=False)
        assert r.status_code == 301 and r.headers["location"] == "/vulnerabilities?view=cve&cve_id=DEBIAN-CVE-2026-1"
        r = await c.get("/findings?status=fixed", follow_redirects=False)
        assert r.headers["location"] == "/vulnerabilities?status=fixed"


@pytest.mark.asyncio
async def test_changelog_page_and_version_in_footer():
    from vigilance import __version__
    from vigilance.web.routes import CHANGELOG_FILE, render_changelog
    assert CHANGELOG_FILE.exists() and f"<h2>{__version__}" in render_changelog()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        r = await c.get("/admin/changelog")
        home = await c.get("/admin/limits")
    assert r.status_code == 200 and f"Version <strong>{__version__}</strong>" in r.text
    assert f"Version {__version__}</a>" in home.text and 'href="/admin/changelog"' in home.text
