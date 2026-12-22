"""Browser pages of the OpenID Connect sign-in: /auth/oidc/login and /auth/oidc/callback."""

import logging
from html import escape
from typing import Optional

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from vigilance.core import oidc

logger = logging.getLogger(__name__)
router = APIRouter()


def _failure(message: str, status_code: int = 400) -> HTMLResponse:
    page = (
        '<!doctype html><html lang="de"><meta charset="utf-8"><title>Anmeldung fehlgeschlagen</title>'
        '<body style="font-family:system-ui;max-width:32rem;margin:4rem auto;padding:0 1rem">'
        f"<h1>Anmeldung fehlgeschlagen</h1><p>{escape(message)}</p>"
        '<p><a href="/">Zurück zu Vigilance</a> · <a href="/auth/oidc/login">Erneut versuchen</a></p></body></html>'
    )
    response = HTMLResponse(page, status_code=status_code)
    response.delete_cookie(oidc.FLOW_COOKIE, path="/auth/oidc")
    return response


@router.get("/auth/oidc/login")
async def login(next: Optional[str] = None):
    if not oidc.is_enabled():
        return _failure("Die Anmeldung mit dem Anmeldedienst ist nicht eingerichtet.", 404)
    try:
        flow = await oidc.start_login(next)
    except oidc.OidcError as exc:
        return _failure(str(exc), 502)
    response = RedirectResponse(flow["url"], status_code=302)
    response.set_cookie(
        oidc.FLOW_COOKIE, flow["flow"], max_age=oidc.FLOW_SECONDS, path="/auth/oidc",
        httponly=True, secure=oidc.cookie_secure(), samesite="lax",
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@router.get("/auth/oidc/callback")
async def callback(request: Request, code: Optional[str] = None, state: Optional[str] = None, error: Optional[str] = None):
    if not oidc.is_enabled():
        return _failure("Die Anmeldung mit dem Anmeldedienst ist nicht eingerichtet.", 404)
    if error or not code or not state:
        logger.warning("OIDC callback without code (error=%r)", error)
        return _failure("Der Anmeldedienst hat die Anmeldung nicht bestätigt.")
    try:
        result = await oidc.finish_login(code, state, request.cookies.get(oidc.FLOW_COOKIE))
    except oidc.OidcError as exc:
        return _failure(str(exc), 403)
    response = RedirectResponse(oidc.safe_next(result["next"]), status_code=302)
    response.set_cookie(
        oidc.SESSION_COOKIE, result["session"], max_age=oidc.SESSION_SECONDS, path="/",
        httponly=True, secure=oidc.cookie_secure(), samesite="lax",
    )
    response.delete_cookie(oidc.FLOW_COOKIE, path="/auth/oidc")
    response.headers["Cache-Control"] = "no-store"
    return response
