"""Shared fixtures for the whole test tree."""

import pytest


@pytest.fixture(params=[True, False], ids=["table_decides", "rollback"])
def decision_mode(request, monkeypatch):
    """Run a test with the decision table deciding and again on the rollback path.

    The value is ``TABLE_DECIDES`` for the run. Tests assert the same verdict in
    both modes wherever the two chains agree, and the authority, reasons and
    table-only fields each mode is meant to produce.
    """
    monkeypatch.setattr("extension_shield.scoring.decision.TABLE_DECIDES", request.param)
    return request.param
