"""Sign-in with an OpenID Connect provider (e.g. Pocket ID) and the browser session it creates.

* Authorization code flow with PKCE. The code is exchanged directly with the provider over TLS,
  so the ID token needs no signature check (OpenID Connect Core 3.1.3.7); issuer, audience,
  nonce and expiry are still checked.
* The session is a signed cookie (HMAC-SHA256 with a key derived from ``VIGILANCE_SECRET_KEY``).
  No new dependency, nothing stored in the database.
* OIDC is on when issuer, client id, client secret, ``VIGILANCE_PUBLIC_URL`` and
  ``VIGILANCE_OIDC_REQUIRED_GROUPS`` are set and the secret key was changed from its default.
  The group is required on purpose (several people use the provider); ``*`` lets everyone in. The API token keeps working as the way back.
"""

import base64
import hashlib
import hmac
import json
import logging
import secrets
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode

import httpx

from vigilance.config import settings

logger = logging.getLogger(__name__)

SESSION_COOKIE = "vigilance_session"
FLOW_COOKIE = "vigilance_oidc"
SESSION_SECONDS = 12 * 3600
FLOW_SECONDS = 600
DEFAULT_SECRET = "change-me-in-production"


class OidcError(Exception):
    """Sign-in failed. The message is safe to show to the user."""


def required_groups() -> List[str]:
    """The one place that reads the setting. An empty list never lets anybody in."""
    return [g.strip() for g in (settings.oidc_required_groups or "").split(",") if g.strip()]


def is_enabled() -> bool:
    return bool(
        settings.oidc_issuer
        and settings.oidc_client_id
        and settings.oidc_client_secret
        and settings.public_url
        and required_groups()
        and settings.secret_key
        and settings.secret_key != DEFAULT_SECRET
    )


def misconfiguration() -> Optional[str]:
    """Why OIDC is half configured (None = fully off or fully on)."""
    parts = [settings.oidc_issuer, settings.oidc_client_id, settings.oidc_client_secret]
    if not any(parts) or is_enabled():
        return None
    if not all(parts):
        return "VIGILANCE_OIDC_ISSUER, _CLIENT_ID and _CLIENT_SECRET must all be set"
    if not settings.public_url:
        return "VIGILANCE_PUBLIC_URL is needed for the redirect address"
    if not required_groups():
        return "VIGILANCE_OIDC_REQUIRED_GROUPS is needed (a group name, or * to let everyone in)"
    return "VIGILANCE_SECRET_KEY must be changed from its default"


def provider_name() -> str:
    return settings.oidc_name or "Pocket ID"


def redirect_uri() -> str:
    return settings.public_url.rstrip("/") + "/auth/oidc/callback"


def cookie_secure() -> bool:
    return settings.public_url.startswith("https://")


# ----------------------------------------------------------------- signed cookies

def _key(purpose: str) -> bytes:
    return hashlib.sha256(f"vigilance:{purpose}:{settings.secret_key}".encode()).digest()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign(purpose: str, payload: Dict[str, Any], lifetime: int) -> str:
    body = dict(payload, exp=int(time.time()) + lifetime)
    raw = _b64(json.dumps(body, separators=(",", ":")).encode())
    mac = _b64(hmac.new(_key(purpose), raw.encode(), hashlib.sha256).digest())
    return f"{raw}.{mac}"


def verify(purpose: str, value: Optional[str]) -> Optional[Dict[str, Any]]:
    if not value or "." not in value:
        return None
    raw, _, mac = value.partition(".")
    expected = _b64(hmac.new(_key(purpose), raw.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(mac, expected):
        return None
    try:
        body = json.loads(_unb64(raw))
    except (ValueError, json.JSONDecodeError):
        return None
    if not isinstance(body, dict) or int(body.get("exp", 0)) < time.time():
        return None
    return body


@dataclass
class SessionUser:
    username: str
    subject: str
    session_id: str = ""
    expires: int = 0


# Sessions ended with "Abmelden": the cookie itself stays valid until it expires, so its id is
# remembered here until then (kept in memory; a restart of Vigilance forgets it, the cookie then
# lives at most SESSION_SECONDS).
_revoked: Dict[str, int] = {}


def revoke(session: "SessionUser") -> None:
    now = time.time()
    for key in [k for k, exp in _revoked.items() if exp < now]:
        del _revoked[key]
    if session.session_id:
        _revoked[session.session_id] = session.expires


def read_session(cookie_value: Optional[str]) -> Optional[SessionUser]:
    if not is_enabled():
        return None
    body = verify("session", cookie_value)
    if not body or not body.get("sub") or str(body.get("sid", "")) in _revoked:
        return None
    return SessionUser(
        username=str(body.get("name") or body["sub"]), subject=str(body["sub"]),
        session_id=str(body.get("sid", "")), expires=int(body.get("exp", 0)),
    )


def make_session(username: str, subject: str) -> str:
    return sign("session", {"sub": subject, "name": username, "sid": secrets.token_urlsafe(16)}, SESSION_SECONDS)


# ----------------------------------------------------------------- provider

def _server_url(url: str) -> str:
    """Server-to-server address: the internal base replaces the public issuer, if one is set."""
    internal = (settings.oidc_internal_url or "").rstrip("/")
    issuer = settings.oidc_issuer.rstrip("/")
    if internal and url.startswith(issuer):
        return internal + url[len(issuer):]
    return url


def _require_secure(url: str) -> None:
    """The ID token is trusted because it comes straight from the provider over TLS, so plain http
    is only accepted for an address set on purpose as VIGILANCE_OIDC_INTERNAL_URL."""
    if url.startswith("https://"):
        return
    internal = (settings.oidc_internal_url or "").rstrip("/")
    if internal and url.startswith(internal):
        return
    logger.error("OIDC address is not https: %s", url)
    raise OidcError("Der Anmeldedienst muss über https erreichbar sein.")


_discovery: Dict[str, Any] = {"at": 0.0, "doc": None}


async def discovery() -> Dict[str, Any]:
    if _discovery["doc"] and time.time() - _discovery["at"] < 3600:
        return _discovery["doc"]
    url = _server_url(settings.oidc_issuer.rstrip("/") + "/.well-known/openid-configuration")
    _require_secure(url)
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            doc = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        logger.error("OIDC discovery failed (%s): %s", url, exc)
        raise OidcError("Der Anmeldedienst ist nicht erreichbar.") from exc
    if str(doc.get("issuer", "")).rstrip("/") != settings.oidc_issuer.rstrip("/"):
        logger.error("OIDC issuer mismatch: %r", doc.get("issuer"))
        raise OidcError("Der Anmeldedienst meldet eine andere Adresse als eingestellt.")
    for field in ("authorization_endpoint", "token_endpoint"):
        if not doc.get(field):
            raise OidcError("Der Anmeldedienst ist unvollständig eingerichtet.")
    _discovery.update(at=time.time(), doc=doc)
    return doc


def safe_next(value: Optional[str]) -> str:
    """Only paths on this site are allowed as the page to return to."""
    if value and value.startswith("/") and not value.startswith("//") and "\\" not in value and "\n" not in value:
        return value
    return "/"


async def start_login(next_url: Optional[str]) -> Dict[str, str]:
    """Returns the provider address to send the browser to and the signed flow cookie."""
    doc = await discovery()
    state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    challenge = _b64(hashlib.sha256(verifier.encode()).digest())
    query = urlencode({
        "response_type": "code",
        "client_id": settings.oidc_client_id,
        "redirect_uri": redirect_uri(),
        "scope": settings.oidc_scopes,
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    flow = sign("flow", {"state": state, "nonce": nonce, "verifier": verifier, "next": safe_next(next_url)}, FLOW_SECONDS)
    return {"url": f"{doc['authorization_endpoint']}?{query}", "flow": flow}


def _claims(id_token: str) -> Dict[str, Any]:
    try:
        return json.loads(_unb64(id_token.split(".")[1]))
    except (IndexError, ValueError, json.JSONDecodeError) as exc:
        raise OidcError("Antwort des Anmeldedienstes ist unlesbar.") from exc


def check_claims(claims: Dict[str, Any], nonce: str, now: Optional[float] = None) -> None:
    """Issuer, audience, expiry, nonce and the optional group requirement."""
    now = now if now is not None else time.time()
    if str(claims.get("iss", "")).rstrip("/") != settings.oidc_issuer.rstrip("/"):
        raise OidcError("Anmeldung vom falschen Dienst.")
    aud = claims.get("aud")
    auds: List[str] = aud if isinstance(aud, list) else [aud]
    if settings.oidc_client_id not in auds:
        raise OidcError("Anmeldung gilt für eine andere Anwendung.")
    if float(claims.get("exp", 0)) < now - 30:
        raise OidcError("Anmeldung ist abgelaufen.")
    if not hmac.compare_digest(str(claims.get("nonce", "")), nonce):
        raise OidcError("Anmeldung passt nicht zur Anfrage. Bitte erneut versuchen.")
    if not claims.get("sub"):
        raise OidcError("Anmeldung ohne Benutzerkennung.")
    required = required_groups()
    if "*" not in required:
        groups = claims.get("groups") or []
        names = {str(g.get("name") if isinstance(g, dict) else g) for g in groups}
        if not names.intersection(required):
            raise OidcError("Dieses Konto hat keinen Zugriff auf Vigilance.")


async def finish_login(code: str, state: str, flow_cookie: Optional[str]) -> Dict[str, str]:
    """Checks the answer of the provider. Returns the session cookie value and the page to return to."""
    flow = verify("flow", flow_cookie)
    if not flow or not hmac.compare_digest(str(flow.get("state", "")), state or ""):
        raise OidcError("Die Anmeldung ist abgelaufen oder gehört zu einem anderen Browser. Bitte erneut versuchen.")
    doc = await discovery()
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri(),
        "client_id": settings.oidc_client_id,
        "client_secret": settings.oidc_client_secret,
        "code_verifier": flow["verifier"],
    }
    token_url = _server_url(doc["token_endpoint"])
    _require_secure(token_url)
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(token_url, data=data)
    except httpx.HTTPError as exc:
        logger.error("OIDC token request failed: %s", exc)
        raise OidcError("Der Anmeldedienst ist nicht erreichbar.") from exc
    if resp.status_code != 200:
        logger.warning("OIDC token request refused: HTTP %s", resp.status_code)
        raise OidcError("Der Anmeldedienst hat die Anmeldung abgelehnt.")
    id_token = resp.json().get("id_token")
    if not id_token:
        raise OidcError("Der Anmeldedienst hat keinen ID-Token geschickt.")
    claims = _claims(id_token)
    check_claims(claims, str(flow["nonce"]))
    name = str(claims.get("preferred_username") or claims.get("email") or claims.get("name") or claims["sub"])
    logger.info("OIDC sign-in: %s", name)
    return {"session": make_session(name, str(claims["sub"])), "next": str(flow.get("next") or "/"), "name": name}
