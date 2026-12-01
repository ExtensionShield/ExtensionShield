"""Supabase JWT verification with locally generated signing keys."""

import json
import time
from unittest.mock import Mock

import jwt
import pytest
import requests
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi import Request

from extension_shield.api import supabase_auth

SUPABASE_URL = "https://example.supabase.co"
JWKS_URL = f"{SUPABASE_URL}/auth/v1/.well-known/jwks.json"
ISSUER = f"{SUPABASE_URL}/auth/v1"
AUDIENCE = "authenticated"
KID = "test-kid"


@pytest.fixture
def mock_settings(monkeypatch):
    settings = Mock(
        supabase_url=SUPABASE_URL,
        supabase_jwks_url=JWKS_URL,
        supabase_jwt_aud=AUDIENCE,
    )
    monkeypatch.setattr(supabase_auth, "get_settings", lambda: settings)
    monkeypatch.setattr(supabase_auth, "_JWKS_CACHE", None)
    return settings


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _public_jwk(private_key, algorithm):
    to_jwk = jwt.get_algorithm_by_name(algorithm).to_jwk
    return json.loads(to_jwk(private_key.public_key())) | {
        "alg": algorithm,
        "kid": KID,
        "use": "sig",
    }


def _signed_token(private_key, algorithm="RS256", claims=None, kid=KID):
    payload = {"sub": "local-test-user", "iss": ISSUER, "aud": AUDIENCE, "exp": time.time() + 60}
    if claims is not None:
        payload = claims(payload)
    return jwt.encode(payload, private_key, algorithm=algorithm, headers={"kid": kid})


@pytest.fixture
def rsa_jwks(monkeypatch, mock_settings, rsa_key):
    key = _public_jwk(rsa_key, "RS256")
    lookup = Mock(return_value={KID: key})
    monkeypatch.setattr(supabase_auth, "_get_jwks_by_kid", lookup)
    return lookup


@pytest.mark.parametrize("algorithm", ["RS256", "ES256"])
def test_verifies_asymmetric_project_token(algorithm, rsa_key, mock_settings, monkeypatch):
    key = rsa_key if algorithm == "RS256" else ec.generate_private_key(ec.SECP256R1())
    monkeypatch.setattr(supabase_auth, "_fetch_jwks", lambda _: {KID: _public_jwk(key, algorithm)})

    payload = supabase_auth.verify_supabase_access_token(_signed_token(key, algorithm))

    assert payload is not None
    assert payload["sub"] == "local-test-user"
    assert payload["iss"] == ISSUER


@pytest.mark.parametrize(
    "claims",
    [
        pytest.param(lambda p: p | {"iss": "https://other.supabase.co/auth/v1"}, id="other-issuer"),
        pytest.param(lambda p: p | {"iss": SUPABASE_URL}, id="malformed-issuer"),
        pytest.param(lambda p: p | {"exp": time.time() - 60}, id="expired"),
        pytest.param(lambda p: p | {"aud": "different"}, id="wrong-audience"),
        pytest.param(lambda p: {k: v for k, v in p.items() if k != "exp"}, id="missing-expiry"),
    ],
)
def test_rejects_invalid_claims(claims, rsa_key, rsa_jwks):
    assert supabase_auth.verify_supabase_access_token(_signed_token(rsa_key, claims=claims)) is None


def test_accepts_list_audience(rsa_key, rsa_jwks):
    token = _signed_token(rsa_key, claims=lambda p: p | {"aud": [AUDIENCE, "other"]})

    assert supabase_auth.verify_supabase_access_token(token)["sub"] == "local-test-user"


def test_accepts_unconfigured_audience(rsa_key, rsa_jwks, mock_settings):
    mock_settings.supabase_jwt_aud = None
    token = _signed_token(rsa_key, claims=lambda p: {k: v for k, v in p.items() if k != "aud"})

    assert supabase_auth.verify_supabase_access_token(token)["sub"] == "local-test-user"


def test_rejects_token_signed_by_a_different_key(rsa_jwks):
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    assert supabase_auth.verify_supabase_access_token(_signed_token(other_key)) is None


def test_refreshes_unknown_key_once(rsa_key, rsa_jwks):
    rsa_jwks.side_effect = [{}, {}]

    assert supabase_auth.verify_supabase_access_token(_signed_token(rsa_key)) is None
    rsa_jwks.assert_called_with(JWKS_URL, refresh=True)
    assert rsa_jwks.call_count == 2


def test_jwks_cache_is_scoped_to_the_configured_url(mock_settings, rsa_key, monkeypatch):
    other_url = "https://other.supabase.co/auth/v1/.well-known/jwks.json"
    fetch = Mock(side_effect=[{KID: _public_jwk(rsa_key, "RS256")}, {}])
    monkeypatch.setattr(supabase_auth, "_fetch_jwks", fetch)

    first = supabase_auth._get_jwks_by_kid(JWKS_URL)
    assert supabase_auth._get_jwks_by_kid(JWKS_URL) is first
    assert supabase_auth._get_jwks_by_kid(other_url) == {}
    assert [call.args for call in fetch.call_args_list] == [(JWKS_URL,), (other_url,)]


def test_jwks_fetch_error_fails_closed(rsa_key, mock_settings, monkeypatch):
    fetch = Mock(side_effect=requests.Timeout)
    monkeypatch.setattr(supabase_auth, "_fetch_jwks", fetch)

    assert supabase_auth.verify_supabase_access_token(_signed_token(rsa_key)) is None


@pytest.mark.parametrize("valid_issuer", [True, False])
def test_get_current_user_id(valid_issuer, rsa_key, rsa_jwks):
    issuer = ISSUER if valid_issuer else "https://other.supabase.co/auth/v1"
    token = _signed_token(rsa_key, claims=lambda p: p | {"iss": issuer})
    request = Request(
        {"type": "http", "headers": [(b"authorization", f"Bearer {token}".encode("ascii"))]}
    )

    assert supabase_auth.get_current_user_id(request) == (
        "local-test-user" if valid_issuer else None
    )


@pytest.mark.parametrize("url", [SUPABASE_URL, SUPABASE_URL + "/"])
def test_get_expected_issuer(url):
    assert supabase_auth._get_expected_issuer(url) == ISSUER


def test_jwks_rotation_refresh_is_bounded_and_can_recover(rsa_key, mock_settings, monkeypatch):
    now = 100.0
    monkeypatch.setattr(supabase_auth.time, "monotonic", lambda: now)
    first = _public_jwk(rsa_key, "RS256")
    rotated_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rotated = _public_jwk(rotated_key, "RS256") | {"kid": "rotated-key"}
    fetch = Mock(side_effect=[{KID: first}, {KID: first}, {rotated["kid"]: rotated}])
    monkeypatch.setattr(supabase_auth, "_fetch_jwks", fetch)
    token = _signed_token(rotated_key, kid=rotated["kid"])

    assert supabase_auth.verify_supabase_access_token(token) is None
    assert supabase_auth.verify_supabase_access_token(token) is None
    assert supabase_auth.verify_supabase_access_token(_signed_token(rsa_key)) is not None
    assert fetch.call_count == 2

    now += supabase_auth._JWKS_RETRY_SECONDS
    assert supabase_auth.verify_supabase_access_token(token)["sub"] == "local-test-user"
    assert fetch.call_count == 3


def test_jwks_provider_failure_has_backoff_without_accepting_expired_keys(
    rsa_key, mock_settings, monkeypatch
):
    now = 100.0
    monkeypatch.setattr(supabase_auth.time, "monotonic", lambda: now)
    key = _public_jwk(rsa_key, "RS256")
    fetch = Mock(side_effect=[{KID: key}, requests.Timeout, requests.Timeout, {KID: key}])
    monkeypatch.setattr(supabase_auth, "_fetch_jwks", fetch)

    token = _signed_token(rsa_key)
    assert supabase_auth.verify_supabase_access_token(token) is not None
    assert supabase_auth.verify_supabase_access_token(_signed_token(rsa_key, kid="unknown")) is None
    assert supabase_auth.verify_supabase_access_token(token) is not None
    assert fetch.call_count == 2

    now += supabase_auth._JWKS_TTL_SECONDS
    assert supabase_auth.verify_supabase_access_token(token) is None
    assert supabase_auth.verify_supabase_access_token(token) is None
    assert fetch.call_count == 3

    now += supabase_auth._JWKS_RETRY_SECONDS
    assert supabase_auth.verify_supabase_access_token(token) is not None
    assert fetch.call_count == 4
