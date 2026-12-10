"""A stored report as a scan writes it, with the signal pack the table replays."""

import json

from extension_shield.workflow.governance_nodes import governance_node
from tests.scoring.utils import make_test_manifest

EXTENSION_ID = "abcd" * 8


def stored_scan(monkeypatch, pack, *, extension_id=EXTENSION_ID):
    """Run the governance node on `pack` and return the row the API keeps.

    The pack is stamped with `extension_id`: a saved pack for another
    extension is never replayed.
    """
    pack = pack.model_copy(update={"extension_id": extension_id})
    monkeypatch.setattr(
        "extension_shield.workflow.governance_nodes.SignalPackBuilder.build",
        lambda *args, **kwargs: pack,
    )
    update = governance_node({"workflow_id": extension_id, "manifest_data": make_test_manifest()}).update
    bundle = update["governance_bundle"]
    return json.loads(
        json.dumps(
            {
                "extension_id": extension_id,
                "extension_name": "Stored",
                "status": "completed",
                "timestamp": "2026-12-09T12:00:00+00:00",
                "visibility": "public",
                "source": "webstore",
                "manifest": make_test_manifest(),
                "governance_bundle": bundle,
                "scoring_v2": bundle["scoring_v2"],
                "sast_results": {"coverage": {"inventory_version": pack.sast.coverage_version}},
            },
            default=str,
        )
    )
