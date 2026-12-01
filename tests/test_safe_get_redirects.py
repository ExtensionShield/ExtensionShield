"""Outbound redirect handling with in-memory HTTP responses."""

from unittest.mock import Mock

import pytest
import requests

from extension_shield.utils import http_safety

START = "https://store.example.test/item"
CDN = "https://cdn.example.test/item"


@pytest.fixture
def transport(monkeypatch):
    resolver = Mock(return_value=["8.8.8.8"])
    monkeypatch.setattr(http_safety, "resolve_host_ips", resolver)
    get = Mock()
    monkeypatch.setattr(http_safety.requests, "get", get)
    return get, resolver


def _response(url, location=None):
    response = Mock(spec=requests.Response)
    response.url = url
    response.status_code = 302 if location is not None else 200
    response.headers = requests.structures.CaseInsensitiveDict()
    if location is not None:
        response.headers["Location"] = location
    response.content = b"synthetic content"
    return response


def test_follows_allowed_relative_redirect_without_resending_params(transport):
    get, resolver = transport
    initial = _response(START, "/canonical")
    final = _response("https://store.example.test/canonical")
    get.side_effect = [initial, final]

    result = http_safety.safe_get(
        START,
        allowed_hosts={"store.example.test"},
        params={"field": "example"},
        headers={"X-API-Key": "example-credential"},
    )

    assert result is final
    assert [call.args[0] for call in get.call_args_list] == [START, final.url]
    assert all(call.kwargs["allow_redirects"] is False for call in get.call_args_list)
    assert get.call_args_list[0].kwargs["params"] == {"field": "example"}
    assert "params" not in get.call_args.kwargs
    assert get.call_args.kwargs["headers"] == {"X-API-Key": "example-credential"}
    assert resolver.call_count == 2
    initial.close.assert_called_once_with()


def test_cross_origin_opt_in_uses_only_noncredential_headers(transport):
    get, resolver = transport
    initial, final = _response(START, CDN), _response(CDN)
    get.side_effect = [initial, final]

    result = http_safety.safe_get(
        START,
        allowed_hosts={"store.example.test"},
        redirect_allowed_hosts={"cdn.example.test"},
        headers={
            "User-Agent": "test-client",
            "x-API-kEy": "example-credential",
            "Authorization": "Bearer test-placeholder",
            "Cookie": "example=placeholder",
            "X-Custom-Credential": "example-other",
        },
        auth=("example-user", "example-password"),
        cookies={"example": "placeholder"},
        cert="synthetic-test-path",
    )

    assert result is final
    assert [call.args for call in resolver.call_args_list] == [
        ("store.example.test",),
        ("cdn.example.test",),
    ]
    assert get.call_args.args == (CDN,)
    assert get.call_args.kwargs["headers"] == {"User-Agent": "test-client"}
    assert {"auth", "cookies", "cert"}.isdisjoint(get.call_args.kwargs)


def test_explicit_no_follow_returns_redirect_untouched(transport):
    get, resolver = transport
    initial = _response(START, CDN)
    get.return_value = initial

    assert (
        http_safety.safe_get(
            START, allowed_hosts={"store.example.test"}, allow_redirects=False, stream=True
        )
        is initial
    )

    assert get.call_count == resolver.call_count == 1
    assert get.call_args.kwargs["allow_redirects"] is False
    initial.close.assert_not_called()


def test_redirect_validated_before_contacting_other_host(transport):
    get, resolver = transport
    initial = _response(START, CDN)
    get.return_value = initial

    with pytest.raises(ValueError, match="Hostname not in allowed list"):
        http_safety.safe_get(START, allowed_hosts={"store.example.test"})

    assert get.call_count == resolver.call_count == 1
    initial.close.assert_called_once_with()


def test_redirect_budget_is_bounded(transport):
    get, _ = transport
    response = _response(START, "/item")
    get.return_value = response

    with pytest.raises(requests.TooManyRedirects, match="redirect limit"):
        http_safety.safe_get(START, allowed_hosts={"store.example.test"})

    assert get.call_count == response.close.call_count == http_safety._MAX_REDIRECTS + 1


def test_redirect_opt_in_does_not_expand_initial_host_allowlist(transport):
    get, _ = transport

    with pytest.raises(ValueError, match="Hostname not in allowed list"):
        http_safety.safe_get(
            CDN,
            allowed_hosts={"store.example.test"},
            redirect_allowed_hosts={"cdn.example.test"},
        )

    get.assert_not_called()


def test_allowlisted_redirect_still_requires_a_public_resolution(transport):
    get, resolver = transport
    get.return_value = _response(START, CDN)
    resolver.side_effect = [["8.8.8.8"], ["127.0.0.1"]]

    with pytest.raises(ValueError, match="resolves to private IP"):
        http_safety.safe_get(
            START,
            allowed_hosts={"store.example.test"},
            redirect_allowed_hosts={"cdn.example.test"},
        )

    assert get.call_count == 1
    assert resolver.call_count == 2


def test_urls_with_userinfo_fail_before_transport(transport):
    get, resolver = transport

    with pytest.raises(ValueError, match="must not contain credentials"):
        http_safety.safe_get(
            "https://synthetic-user:placeholder@store.example.test/item",
            allowed_hosts={"store.example.test"},
        )

    get.assert_not_called()
    resolver.assert_not_called()
