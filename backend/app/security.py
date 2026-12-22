"""Local dashboard access and optional API keys for other clients."""
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import ip_address
from secrets import compare_digest
from urllib.parse import urlsplit

from app.config import settings
from app.database import get_db
from fastapi import Depends, HTTPException, Request, WebSocket, WebSocketException
from fastapi.security import APIKeyHeader
from sqlalchemy.orm import Session

key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


@dataclass(frozen=True)
class Principal:
    name: str
    role: str


def _loopback(hostname):
    if hostname == "localhost":
        return True
    try:
        return ip_address(hostname).is_loopback
    except (ValueError, TypeError):
        return False


def local_request(connection):
    # Validate both the peer and Host to reject remote clients and DNS rebinding.
    if not connection.client or not _loopback(connection.client.host):
        return False
    try:
        if not _loopback(connection.url.hostname):
            return False
    except ValueError:
        return False
    origin = connection.headers.get("origin")
    if origin is None:
        return True
    try:
        parsed = urlsplit(origin)
        if parsed.scheme not in {"http", "https"} or not _loopback(parsed.hostname):
            return False
        return origin in settings.CORS_ORIGINS or parsed.netloc == connection.url.netloc
    except ValueError:
        return False


def identify(token):
    if token:
        digest = sha256(token.encode()).hexdigest()
        for name, record in settings.API_KEYS.items():
            if compare_digest(digest, record.sha256):
                return Principal(name, record.role)
    return None


def authenticate(request: Request, token: str | None = Depends(key_header)) -> Principal:
    if token is None and settings.LOCAL_DASHBOARD and local_request(request):
        return Principal("local-dashboard", "analyst")
    user = identify(token)
    if user is None:
        raise HTTPException(401, "A valid API key is required.", headers={"WWW-Authenticate": "APIKey"})
    return user


def authenticate_socket(websocket: WebSocket):
    # Browser WebSockets cannot set custom headers. Keep credentials out of URLs and access logs.
    protocols = websocket.scope.get("subprotocols", [])
    token = websocket.headers.get("x-api-key")
    if not token and "ids-ai" in protocols:
        token = next((p[4:] for p in protocols if p.startswith("key.")), None)
    if token is None and settings.LOCAL_DASHBOARD and local_request(websocket):
        return
    if not identify(token):
        raise WebSocketException(code=1008)


def audited_db(user: Principal = Depends(authenticate), db: Session = Depends(get_db)):
    db.info["actor"] = user.name
    return db


def admin_db(user: Principal = Depends(authenticate), db: Session = Depends(audited_db)):
    if user.role != "admin":
        raise HTTPException(403, "Administrator access required.")
    return db
