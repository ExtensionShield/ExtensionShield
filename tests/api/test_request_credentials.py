"""Credential handling uses synthetic values and does not contact providers."""

import asyncio
import threading
from types import SimpleNamespace

import pytest
import sentry_sdk
from starlette.requests import Request

from extension_shield.api import main


@pytest.mark.parametrize("headers_as_pairs", [False, True])
def test_error_telemetry_removes_credential_headers(monkeypatch, headers_as_pairs):
    options = {}
    monkeypatch.setattr(main, "get_settings", lambda: SimpleNamespace(is_prod=lambda: True))
    monkeypatch.setenv("SENTRY_DSN", "https://synthetic.invalid/1")
    monkeypatch.setattr(sentry_sdk, "init", lambda **kwargs: options.update(kwargs))
    main._init_sentry()

    headers = {
        "Authorization": "fake bearer",
        "Cookie": "fake cookie",
        "X-Admin-Key": "fake admin",
        "x-AdMiN-ReScAn-ToKeN": "fake rescan",
        "Accept": "application/json",
    }
    original = {
        "method": "POST",
        "url": "https://synthetic.invalid/api/scan/trigger",
        "query_string": "fake=query",
        "headers": list(headers.items()) if headers_as_pairs else headers,
        "data": {"private": "synthetic"},
        "cookies": "fake cookies",
    }
    result = options["before_send"]({"request": original}, {})
    assert result["request"] == {"method": "POST"}
    assert options["send_default_pii"] is False


@pytest.mark.parametrize("has_token", [False, True])
def test_request_auth_uses_worker_only_for_bearer_candidates(monkeypatch, has_token):
    thread_id = threading.get_ident()
    verifier_threads = []

    def fake_verify(request):
        verifier_threads.append(threading.get_ident())
        return "synthetic-user"

    async def downstream(request):
        return request.state.user_id

    monkeypatch.setattr(main, "_get_current_user_id", fake_verify)
    headers = [(b"authorization", b"Bearer synthetic")] if has_token else []
    request = Request({"type": "http", "headers": headers})
    result = asyncio.run(main.attach_user_context(request, downstream))

    if has_token:
        assert result == "synthetic-user"
        assert len(verifier_threads) == 1 and verifier_threads[0] != thread_id
    else:
        assert result is None
        assert not verifier_threads
