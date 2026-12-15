"""The API's CSP policy follows ENV, not the presence of a built site."""

import inspect
import types

import pytest

from extension_shield.api import main
from extension_shield.core import config


@pytest.mark.parametrize(
    "env, is_dev", [("prod", False), ("production", False), ("dev", True), (None, True)]
)
def test_csp_mode_follows_env(monkeypatch, env, is_dev):
    """Assert the strict policy is chosen exactly when ENV names production."""
    name = config._parse_env_name(env)  # pylint: disable=protected-access
    settings = types.SimpleNamespace(is_prod=lambda: name == "prod")
    monkeypatch.setattr(main, "get_settings", lambda: settings)
    assert main._csp_is_dev() is is_dev  # pylint: disable=protected-access


def test_static_site_does_not_decide():
    """Assert the built-site check is gone from the CSP decision."""
    assert "STATIC_DIR" not in inspect.getsource(
        main._csp_is_dev
    )  # pylint: disable=protected-access
