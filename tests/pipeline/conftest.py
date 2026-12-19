"""Fixtures for the pipeline tests."""

import pytest

from tests.provider_stub import sample_package


@pytest.fixture(scope="module")
def package_bytes():
    """The sample package, built once: a zip names the time it was written."""
    return sample_package()
