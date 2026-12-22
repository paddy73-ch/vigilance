import base64
import json
import time
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vigilance.config import settings
from vigilance.core import auth_token, oidc
from vigilance.database.base import get_db
from vigilance.main import app

ISSUER = "https://id.example.ch"
DOC = {
    "issuer": ISSUER,
    "authorization_endpoint": ISSUER + "/authorize",
    "token_endpoint": ISSUER + "/api/oidc/token",
}


@pytest.fixture(autouse=True)
def oidc_on(monkeypatch):
    monkeypatch.setattr(settings, "oidc_issuer", ISSUER)
    monkeypatch.setattr(settings, "oidc_internal_url", "")
    monkeypatch.setattr(settings, "oidc_client_id", "vig")
    monkeypatch.setattr(settings, "oidc_client_secret", "s3cret")
    monkeypatch.setattr(settings, "oidc_required_groups", "*")
    monkeypatch.setattr(settings, "public_url", "https://vigilance.example.ch")
    monkeypatch.setattr(settings, "secret_key", "a-real-secret-for-tests")
    oidc._discovery.update(at=time.time(), doc=DOC)
    yield
    oidc._discovery.update(at=0.0, doc=None)


def id_token(**claims):
    body = {"iss": ISSUER, "aud": "vig", "sub": "u1", "preferred_username": "patrick",
            "nonce": "n1", "exp": time.time() + 300, **claims}
    raw = base64.urlsafe_b64encode(json.dumps(body).encode()).rstrip(b"=").decode()
    return f"x.{raw}.y"


# ---------------------------------------------------------------- switch and cookies

def test_enabled_only_with_everything_set(monkeypatch):
    assert oidc.is_enabled()
    monkeypatch.setattr(settings, "secret_key", "change-me-in-production")
    assert not oidc.is_enabled()
    assert "SECRET_KEY" in oidc.misconfiguration()
    monkeypatch.setattr(settings, "secret_key", "ok")
    monkeypatch.setattr(settings, "public_url", "")
    assert not oidc.is_enabled()


def test_group_is_required_to_switch_on(monkeypatch):
    monkeypatch.setattr(settings, "oidc_required_groups", "")
    assert not oidc.is_enabled()
    assert "REQUIRED_GROUPS" in oidc.misconfiguration()
    monkeypatch.setattr(settings, "oidc_required_groups", "vigilance")
    assert oidc.is_enabled()


@pytest.mark.parametrize("value", ["", " ", ",", " , ,"])
def test_empty_group_setting_never_lets_anybody_in(monkeypatch, value):
    monkeypatch.setattr(settings, "oidc_required_groups", value)
    assert not oidc.is_enabled()
    claims = {"iss": ISSUER, "aud": "vig", "sub": "u1", "nonce": "n1", "exp": time.time() + 60, "groups": ["x"]}
    with pytest.raises(oidc.OidcError):
        oidc.check_claims(claims, "n1")


def test_off_when_nothing_configured(monkeypatch):
    for field in ("oidc_issuer", "oidc_client_id", "oidc_client_secret"):
        monkeypatch.setattr(settings, field, "")
    assert not oidc.is_enabled()
    assert oidc.misconfiguration() is None


def test_signed_cookie_roundtrip_and_tamper():
    value = oidc.make_session("patrick", "u1")
    assert oidc.read_session(value).username == "patrick"
    raw, _, mac = value.partition(".")
    assert oidc.read_session(raw + "." + mac[:-2] + "AA") is None
    assert oidc.read_session(value + "x") is None
    assert oidc.read_session(None) is None


def test_cookie_expires_and_depends_on_key(monkeypatch):
    expired = oidc.sign("session", {"sub": "u1"}, -10)
    assert oidc.read_session(expired) is None
    value = oidc.make_session("patrick", "u1")
    monkeypatch.setattr(settings, "secret_key", "another-key")
    assert oidc.read_session(value) is None


def test_flow_cookie_is_not_a_session():
    flow = oidc.sign("flow", {"sub": "u1", "state": "s"}, 60)
    assert oidc.read_session(flow) is None


@pytest.mark.parametrize("value,expected", [
    ("/hosts", "/hosts"), ("/a?b=1", "/a?b=1"), (None, "/"), ("", "/"),
    ("//evil.example", "/"), ("https://evil.example", "/"), ("/\\evil", "/"), ("evil", "/"),
])
def test_safe_next(value, expected):
    assert oidc.safe_next(value) == expected


# ---------------------------------------------------------------- claims

def test_claims_ok():
    oidc.check_claims(json.loads(base64.urlsafe_b64decode(id_token().split(".")[1] + "==")), "n1")


@pytest.mark.parametrize("change", [
    {"iss": "https://evil.example"}, {"aud": "other"}, {"nonce": "wrong"},
    {"exp": time.time() - 600}, {"sub": ""},
])
def test_claims_rejected(change):
    claims = {"iss": ISSUER, "aud": "vig", "sub": "u1", "nonce": "n1", "exp": time.time() + 60, **change}
    with pytest.raises(oidc.OidcError):
        oidc.check_claims(claims, "n1")


def test_audience_list_and_groups(monkeypatch):
    claims = {"iss": ISSUER, "aud": ["x", "vig"], "sub": "u1", "nonce": "n1", "exp": time.time() + 60}
    oidc.check_claims(claims, "n1")
    monkeypatch.setattr(settings, "oidc_required_groups", "admins, ops")
    with pytest.raises(oidc.OidcError):
        oidc.check_claims(claims, "n1")
    oidc.check_claims({**claims, "groups": [{"name": "ops"}]}, "n1")
    oidc.check_claims({**claims, "groups": ["admins"]}, "n1")


def test_internal_url_for_server_requests(monkeypatch):
    monkeypatch.setattr(settings, "oidc_internal_url", "http://172.20.0.40:1411/")
    assert oidc._server_url(ISSUER + "/api/oidc/token") == "http://172.20.0.40:1411/api/oidc/token"
    assert oidc._server_url("https://other.example/x") == "https://other.example/x"


# ---------------------------------------------------------------- pages and API

@pytest_asyncio.fixture
async def client(db_engine, monkeypatch):
    maker = async_sessionmaker(db_engine, class_=AsyncSession, expire_on_commit=False)

    async def override_get_db():
        async with maker() as session:
            yield session
            await session.commit()

    app.dependency_overrides[get_db] = override_get_db
    monkeypatch.setattr(settings, "api_token", "")
    monkeypatch.setattr(settings, "trusted_proxies", "")
    auth_token.reset_failures()
    transport = httpx.ASGITransport(app=app, client=("192.0.2.47", 51000))
    async with httpx.AsyncClient(transport=transport, base_url="https://vigilance.example.ch") as c:
        yield c
    app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_login_redirects_with_pkce_and_flow_cookie(client):
    resp = await client.get("/auth/oidc/login", params={"next": "/hosts"}, follow_redirects=False)
    assert resp.status_code == 302
    url = urlparse(resp.headers["location"])
    query = parse_qs(url.query)
    assert url.geturl().startswith(ISSUER + "/authorize?")
    assert query["code_challenge_method"] == ["S256"] and query["client_id"] == ["vig"]
    assert query["redirect_uri"] == ["https://vigilance.example.ch/auth/oidc/callback"]
    cookie = resp.headers["set-cookie"].lower()
    assert "httponly" in cookie and "secure" in cookie and "samesite=lax" in cookie
    flow = oidc.verify("flow", resp.cookies.get(oidc.FLOW_COOKIE))
    assert flow["next"] == "/hosts" and flow["state"] == query["state"][0]


class FakeClient:
    status = 200
    body = {}

    def __init__(self, *a, **k):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def post(self, url, data=None):
        FakeClient.last = (url, data)
        return httpx.Response(FakeClient.status, json=FakeClient.body)


async def _start(client):
    resp = await client.get("/auth/oidc/login", params={"next": "/hosts"}, follow_redirects=False)
    query = parse_qs(urlparse(resp.headers["location"]).query)
    return query["state"][0], query["nonce"][0], resp.cookies.get(oidc.FLOW_COOKIE)


@pytest.mark.asyncio
async def test_callback_creates_session_that_allows_writing(client, monkeypatch):
    monkeypatch.setattr(oidc.httpx, "AsyncClient", FakeClient)
    state, nonce, flow = await _start(client)
    FakeClient.status, FakeClient.body = 200, {"id_token": id_token(nonce=nonce)}
    client.cookies.set(oidc.FLOW_COOKIE, flow, path="/auth/oidc")
    resp = await client.get("/auth/oidc/callback", params={"code": "abc", "state": state}, follow_redirects=False)
    assert resp.status_code == 302 and resp.headers["location"] == "/hosts"
    assert FakeClient.last[1]["code_verifier"] and FakeClient.last[1]["client_secret"] == "s3cret"
    session = resp.cookies.get(oidc.SESSION_COOKIE)
    assert oidc.read_session(session).username == "patrick"

    client.cookies.clear()
    client.cookies.set(oidc.SESSION_COOKIE, session)
    me = await client.get("/api/auth/me")
    assert me.status_code == 200 and me.json()["auth_method"] == "oidc"
    status = (await client.get("/api/auth/status")).json()
    assert status == {"oidc": True, "provider": "Pocket ID", "user": "patrick"}


@pytest.mark.asyncio
async def test_session_write_needs_same_site(client):
    client.cookies.set(oidc.SESSION_COOKIE, oidc.make_session("patrick", "u1"))
    assert (await client.post("/api/auth/token")).status_code == 403
    cross = await client.post("/api/auth/token", headers={"Origin": "https://evil.example"})
    assert cross.status_code == 403
    same = await client.post("/api/auth/token", headers={"Origin": "https://vigilance.example.ch"})
    assert same.status_code == 200


@pytest.mark.asyncio
async def test_callback_rejects_wrong_state_and_refusal(client, monkeypatch):
    monkeypatch.setattr(oidc.httpx, "AsyncClient", FakeClient)
    state, nonce, flow = await _start(client)
    client.cookies.set(oidc.FLOW_COOKIE, flow, path="/auth/oidc")
    bad = await client.get("/auth/oidc/callback", params={"code": "abc", "state": "other"})
    assert bad.status_code == 403 and oidc.SESSION_COOKIE not in bad.cookies
    FakeClient.status, FakeClient.body = 400, {"error": "invalid_grant"}
    refused = await client.get("/auth/oidc/callback", params={"code": "abc", "state": state})
    assert refused.status_code == 403
    nothing = await client.get("/auth/oidc/callback", params={"error": "access_denied"})
    assert nothing.status_code == 400


@pytest.mark.asyncio
async def test_wrong_nonce_in_id_token_is_refused(client, monkeypatch):
    monkeypatch.setattr(oidc.httpx, "AsyncClient", FakeClient)
    state, nonce, flow = await _start(client)
    FakeClient.status, FakeClient.body = 200, {"id_token": id_token(nonce="not-mine")}
    client.cookies.set(oidc.FLOW_COOKIE, flow, path="/auth/oidc")
    resp = await client.get("/auth/oidc/callback", params={"code": "abc", "state": state})
    assert resp.status_code == 403 and oidc.SESSION_COOKIE not in resp.cookies


@pytest.mark.asyncio
async def test_off_when_not_configured(client, monkeypatch):
    monkeypatch.setattr(settings, "oidc_issuer", "")
    assert (await client.get("/auth/oidc/login")).status_code == 404
    client.cookies.set(oidc.SESSION_COOKIE, oidc.make_session("patrick", "u1"))
    assert (await client.get("/api/auth/me")).status_code == 401
    assert (await client.get("/api/auth/status")).json() == {"oidc": False, "provider": None, "user": None}


@pytest.mark.asyncio
async def test_logout_clears_cookie(client):
    client.cookies.set(oidc.SESSION_COOKIE, oidc.make_session("patrick", "u1"))
    resp = await client.post("/api/auth/logout", headers={"Origin": "https://vigilance.example.ch"})
    assert resp.status_code == 200
    assert oidc.SESSION_COOKIE in resp.headers["set-cookie"] and "Max-Age=0" in resp.headers["set-cookie"]
    cross = await client.post("/api/auth/logout", headers={"Origin": "https://evil.example"})
    assert cross.status_code == 403


@pytest.mark.asyncio
async def test_logout_revokes_the_session_id(client):
    value = oidc.make_session("patrick", "u1")
    client.cookies.set(oidc.SESSION_COOKIE, value)
    assert (await client.get("/api/auth/me")).status_code == 200
    await client.post("/api/auth/logout", headers={"Origin": "https://vigilance.example.ch"})
    client.cookies.set(oidc.SESSION_COOKIE, value)  # a copy of the old cookie
    assert (await client.get("/api/auth/me")).status_code == 401
    assert oidc.read_session(oidc.make_session("patrick", "u1")) is not None


@pytest.mark.asyncio
async def test_plain_http_provider_refused_unless_internal(monkeypatch):
    monkeypatch.setattr(settings, "oidc_issuer", "http://id.example.ch")
    oidc._discovery.update(at=0.0, doc=None)
    with pytest.raises(oidc.OidcError):
        await oidc.discovery()
    monkeypatch.setattr(settings, "oidc_internal_url", "http://172.20.0.40:1411")
    oidc._require_secure(oidc._server_url("http://id.example.ch/api/oidc/token"))
