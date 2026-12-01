"""
Supabase JWT verification (JWKS) for FastAPI.

Design goals:
- Best-effort identity extraction: invalid/missing token => user_id None
- No persistence of tokens, IPs, or PII
- Cache JWKS in-memory with TTL to avoid repeated network calls
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from threading import Lock
from typing import Any, Dict, Optional

import jwt
import requests
from fastapi import Request

from extension_shield.core.config import get_settings


@dataclass(frozen=True)
class _JwksCache:
    url: str
    keys: Dict[str, Dict[str, Any]]
    fetched_at: Optional[float]
    retry_after: float = 0.0

    def fresh_keys(self, url: str, now: float) -> Optional[Dict[str, Dict[str, Any]]]:
        if self.url == url and self.fetched_at is not None:
            if now - self.fetched_at < _JWKS_TTL_SECONDS:
                return self.keys
        return None


_JWKS_CACHE: Optional[_JwksCache] = None
_JWKS_TTL_SECONDS = 60 * 60  # 1 hour
_JWKS_RETRY_SECONDS = 5
_JWKS_LOCK = Lock()
_SIGNING_ALGORITHMS = {
    "RS256": "RSA",
    "RS384": "RSA",
    "RS512": "RSA",
    "ES256": "EC",
    "ES384": "EC",
    "ES512": "EC",
}


def _fetch_jwks(jwks_url: str) -> Dict[str, Dict[str, Any]]:
    resp = requests.get(jwks_url, timeout=5)
    resp.raise_for_status()
    body = resp.json()
    keys = body.get("keys") if isinstance(body, dict) else None
    if not isinstance(keys, list):
        raise ValueError("Invalid JWKS response")

    by_kid: Dict[str, Dict[str, Any]] = {}
    for key in keys:
        kid = key.get("kid") if isinstance(key, dict) else None
        if isinstance(kid, str) and kid:
            if kid in by_kid:
                raise ValueError("Duplicate JWKS key ID")
            by_kid[kid] = key
    return by_kid


def _get_jwks_by_kid(jwks_url: str, *, refresh: bool = False) -> Dict[str, Dict[str, Any]]:
    global _JWKS_CACHE
    cached = _JWKS_CACHE
    if not refresh and cached is not None:
        keys = cached.fresh_keys(jwks_url, time.monotonic())
        if keys is not None:
            return keys

    # Coalesce concurrent cache misses and limit provider calls for unknown key IDs.
    with _JWKS_LOCK:
        now = time.monotonic()
        cached = _JWKS_CACHE
        fresh = cached.fresh_keys(jwks_url, now) if cached is not None else None
        if not refresh and fresh is not None:
            return fresh
        if cached is not None and cached.url == jwks_url and now < cached.retry_after:
            return fresh if fresh is not None else {}

        try:
            keys = _fetch_jwks(jwks_url)
        except (requests.RequestException, ValueError):
            # Keep fresh keys available through a failed rotation check.
            _JWKS_CACHE = _JwksCache(
                url=jwks_url,
                keys=fresh if fresh is not None else {},
                fetched_at=cached.fetched_at if fresh is not None and cached is not None else None,
                retry_after=time.monotonic() + _JWKS_RETRY_SECONDS,
            )
            raise

        fetched_at = time.monotonic()
        _JWKS_CACHE = _JwksCache(
            url=jwks_url,
            keys=keys,
            fetched_at=fetched_at,
            retry_after=fetched_at + _JWKS_RETRY_SECONDS if refresh else 0.0,
        )
        return keys


def _get_expected_issuer(supabase_url: str) -> str:
    """Derive the expected JWT issuer from the Supabase URL."""
    return f"{supabase_url.rstrip('/')}/auth/v1"


def verify_supabase_access_token(token: str) -> Optional[Dict[str, Any]]:
    """
    Verify a Supabase access token using the project's JWKS.

    Validates:
    - Signature (RSA or EC via server-configured JWKS)
    - Expiration (exp)
    - Audience (aud) if configured
    - Issuer (iss) must match {SUPABASE_URL}/auth/v1

    Returns:
        Decoded JWT payload dict if valid; otherwise None.
    """
    settings = get_settings()
    jwks_url = settings.supabase_jwks_url
    aud = settings.supabase_jwt_aud
    supabase_url = settings.supabase_url
    if not jwks_url or not supabase_url:
        return None

    expected_issuer = _get_expected_issuer(supabase_url)

    try:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            return None

        jwk_data = _get_jwks_by_kid(jwks_url).get(kid)
        if jwk_data is None:
            jwk_data = _get_jwks_by_kid(jwks_url, refresh=True).get(kid)
        if jwk_data is None:
            return None

        algorithm = jwk_data.get("alg")
        if (
            not isinstance(algorithm, str)
            or algorithm not in _SIGNING_ALGORITHMS
            or jwk_data.get("kty") != _SIGNING_ALGORITHMS[algorithm]
            or jwk_data.get("use", "sig") != "sig"
        ):
            return None

        return jwt.decode(
            token,
            key=jwt.PyJWK.from_dict(jwk_data, algorithm=algorithm),
            algorithms=[algorithm],
            audience=aud,
            issuer=expected_issuer,
            options={"require": ["exp", "iss"], "verify_aud": bool(aud)},
        )
    except (jwt.PyJWTError, requests.RequestException, TypeError, ValueError, OverflowError):
        return None


def get_current_user_id(request: Request) -> Optional[str]:
    """
    Best-effort user identity extraction from Authorization header.
    """
    authz = request.headers.get("authorization") or request.headers.get("Authorization")
    if not authz:
        return None
    parts = authz.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None

    payload = verify_supabase_access_token(parts[1])
    if not payload:
        return None
    sub = payload.get("sub")
    return str(sub) if sub else None
