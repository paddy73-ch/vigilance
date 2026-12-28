"""Docker page: /docker and /api/docker-images (all hosts, images with the Trivy result)."""
import json

import httpx
import pytest

from vigilance.database import crud
from vigilance.main import app


@pytest.mark.asyncio
async def test_docker_page_renders():
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        r = await c.get("/docker")
    assert r.status_code == 200 and "dockerPage" in r.text and 'href="/docker"' in r.text


@pytest.mark.asyncio
async def test_overview_lists_images_with_trivy(db_session):
    from vigilance.api.routes.views import docker_images_overview
    from vigilance.discovery.trivy import STATE_KEY
    db = db_session
    node = await crud.create_proxmox_node(db, name="pve", url="https://pve:8006", token_id="t", token_secret="s")
    ex = {"supported": True, "root": True, "docker": {
        "used": ["nginx:1.27"], "images": [{"repository": "nginx", "tag": "1.27", "id": "sha256:aaa", "created": "2026-12-01 00:00:00"}]}}
    inv = await crud.upsert_inventory(db, proxmox_node_id=node.id, vmid=111, name="docker-all", type="lxc", status="running",
                                      removal_check=json.dumps({"exposure": ex}))
    await crud.set_setting(db, STATE_KEY, json.dumps({str(inv.id): {
        "checked_at": "2026-12-28T19:28:17Z",
        "images": {"nginx:1.27": {"counts": {"CRITICAL": 2, "HIGH": 3}, "fixable": {"CRITICAL": 1, "HIGH": 0}, "top": [], "error": None}}}}), "t")
    await db.commit()
    res = await docker_images_overview(db, None)
    assert len(res["images"]) == 1 and res["images"][0]["host"] == "docker-all"
    assert res["images"][0]["trivy"]["counts"]["CRITICAL"] == 2
    assert res["checked"][0]["host"] == "docker-all" and res["trivy_enabled"] is True


def test_asset_version_changes_with_the_static_files():
    from vigilance.web.routes import _asset_version
    from vigilance import __version__
    v = _asset_version()
    assert v.startswith(__version__ + "-") and len(v) == len(__version__) + 9
