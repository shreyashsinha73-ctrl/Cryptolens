"""
backend/core/security.py
------------------------
Security hardening utilities:
- API auth token verification for mutating / expensive endpoints
- WebSocket authentication (token carried in the Sec-WebSocket-Protocol header)
- Strict job_id validation and path-traversal prevention
- Network interface allow-listing for live capture

Auth model
~~~~~~~~~~
* ``API_AUTH_TOKEN`` set   -> every protected call must present it via
  ``Authorization: Bearer <token>`` or ``X-API-Token: <token>``.
  Tokens are never accepted in the query string (they leak into logs,
  browser history and Referer headers).
* ``API_AUTH_TOKEN`` unset -> fail closed: only direct loopback clients
  (local development) are allowed. Anything arriving through a proxy or
  from a remote address is rejected with 503 until a token is configured.
* ``DISABLE_API_AUTH=true`` -> explicit opt-out for isolated lab use only.
  It is refused when ``ENVIRONMENT=production``.
"""

import ipaddress
import hmac
import logging
import os
import re
from typing import Iterable, Optional

from fastapi import HTTPException, Request, WebSocket

logger = logging.getLogger(__name__)

WS_SUBPROTOCOL = "cryptolens.v1"
_MIN_TOKEN_LENGTH = 24


def _env_true(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in ("true", "1", "yes")


def is_production() -> bool:
    return os.getenv("ENVIRONMENT", "development").strip().lower() in ("prod", "production")


def _configured_token() -> Optional[str]:
    token = (os.getenv("API_AUTH_TOKEN") or "").strip()
    return token or None


def auth_disabled() -> bool:
    if not _env_true("DISABLE_API_AUTH"):
        return False
    if is_production():
        logger.error("DISABLE_API_AUTH is ignored when ENVIRONMENT=production.")
        return False
    return True


def log_auth_posture() -> None:
    """Emit a one-line description of the auth posture at startup. Never logs the token."""
    token = _configured_token()
    if auth_disabled():
        logger.warning("API authentication is DISABLED (DISABLE_API_AUTH=true). Lab use only.")
    elif token:
        if len(token) < _MIN_TOKEN_LENGTH:
            logger.warning(
                "API_AUTH_TOKEN is shorter than %d characters; use `python -c \"import secrets;"
                "print(secrets.token_urlsafe(32))\"` to generate a strong one.",
                _MIN_TOKEN_LENGTH,
            )
        logger.info("API authentication enabled (token loaded from environment).")
    else:
        logger.warning(
            "API_AUTH_TOKEN is not set: protected endpoints only accept direct loopback clients."
        )


def get_active_token() -> Optional[str]:
    """Return the configured API auth token, or None when unset."""
    return _configured_token()


def _is_direct_loopback(host: Optional[str], headers) -> bool:
    """True only for a loopback peer that is not relaying a request for someone else."""
    if headers.get("x-forwarded-for") or headers.get("forwarded") or headers.get("x-real-ip"):
        return False
    if host == "testclient":  # Starlette TestClient peer name
        return True
    if not host:
        return False
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _token_matches(provided: Optional[str], expected: str) -> bool:
    if not provided:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def _extract_header_token(headers) -> Optional[str]:
    auth_header = headers.get("authorization") or ""
    if auth_header[:7].lower() == "bearer ":
        return auth_header[7:].strip() or None
    x_token = headers.get("x-api-token")
    if x_token:
        return x_token.strip() or None
    return None


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=401,
        detail="Unauthorized: missing or invalid API token. Send Authorization: Bearer <token>.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def verify_api_auth(request: Optional[Request] = None) -> bool:
    """
    Enforce API auth on protected endpoints. Raises HTTPException on failure.
    A missing request is treated as unauthenticated (fail closed): routes must
    declare ``request: Request`` without a default so FastAPI injects it.
    """
    if request is None:
        raise _unauthorized()
    if auth_disabled():
        return True

    expected = _configured_token()
    if expected is None:
        client_host = request.client.host if request.client else None
        if _is_direct_loopback(client_host, request.headers):
            return True
        raise HTTPException(
            status_code=503,
            detail="Server authentication is not configured. Set API_AUTH_TOKEN on the backend.",
        )

    if not _token_matches(_extract_header_token(request.headers), expected):
        raise _unauthorized()
    return True


def _ws_offered_subprotocols(websocket: WebSocket) -> list[str]:
    raw = websocket.headers.get("sec-websocket-protocol") or ""
    return [p.strip() for p in raw.split(",") if p.strip()]


def authenticate_websocket(websocket: WebSocket) -> tuple[bool, Optional[str]]:
    """
    Authenticate a WebSocket handshake. Browsers cannot set custom headers on
    WebSockets, so the client offers subprotocols ``["cryptolens.v1", <token>]``.
    Returns (allowed, subprotocol_to_accept).
    """
    offered = _ws_offered_subprotocols(websocket)
    accept_proto = WS_SUBPROTOCOL if WS_SUBPROTOCOL in offered else None

    if auth_disabled():
        return True, accept_proto

    expected = _configured_token()
    if expected is None:
        client_host = websocket.client.host if websocket.client else None
        return _is_direct_loopback(client_host, websocket.headers), accept_proto

    header_token = _extract_header_token(websocket.headers)
    candidates: Iterable[str] = [header_token] if header_token else [p for p in offered if p != WS_SUBPROTOCOL]
    for candidate in candidates:
        if _token_matches(candidate, expected):
            return True, accept_proto
    return False, None


def is_origin_allowed(origin: Optional[str], allowed_origins: Iterable[str]) -> bool:
    """WebSockets bypass CORS, so the Origin header has to be checked by hand."""
    if not origin:
        return True  # non-browser clients (CLI tools, scripts) send no Origin
    allowed = set(allowed_origins)
    return "*" in allowed or origin in allowed


_SAFE_JOB_ID_RE = re.compile(r"^[a-zA-Z0-9_\-]{1,64}$")


def validate_job_id(job_id: str) -> str:
    """Validate job_id format and reject path traversal attempts."""
    if not job_id or not isinstance(job_id, str):
        raise HTTPException(status_code=400, detail="Missing job_id")
    if not _SAFE_JOB_ID_RE.match(job_id):
        raise HTTPException(
            status_code=400,
            detail="Invalid job_id: must be 1-64 alphanumeric, dash or underscore characters",
        )
    return job_id


_IFACE_RE = re.compile(r"^[a-zA-Z0-9_.:\-]{1,15}$")


def _allowed_interfaces() -> set[str]:
    configured = os.getenv("LIVE_CAPTURE_INTERFACES", "").strip()
    if configured:
        return {i.strip() for i in configured.split(",") if i.strip()}

    allowed = {"any"}
    try:
        allowed.update(name for _, name in __import__("socket").if_nameindex())
    except Exception:
        pass
    try:
        from scapy.all import get_if_list
        allowed.update(get_if_list())
    except Exception:
        pass
    return allowed


def validate_interface(interface: str) -> str:
    """
    Validate a capture interface. Only interfaces that actually exist on the host
    (or the LIVE_CAPTURE_INTERFACES allow-list when set) are accepted.
    """
    if not interface or not _IFACE_RE.match(interface):
        raise HTTPException(status_code=400, detail="Invalid interface name")
    if interface not in _allowed_interfaces():
        raise HTTPException(status_code=400, detail=f"Interface '{interface}' is not permitted for capture")
    return interface
