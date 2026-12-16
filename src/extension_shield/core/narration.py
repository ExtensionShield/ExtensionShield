"""Which scans may use a language model.

Only a scan of a published store listing. A private upload never does: nothing
about it is sent to a model provider, while it is scanned or when its report is
read. A scan counts as a store scan when both its source and its input say so;
anything else, including a state that names no source, is refused.
"""

from contextlib import contextmanager
from typing import Any, Iterator, Mapping

from extension_shield.llm.clients.permit import permit_model_calls
from extension_shield.utils.extension import is_chrome_extension_id, is_chrome_extension_store_url

STORE_SCAN = "webstore"
UPLOAD_SCAN = "upload"


def model_calls_allowed(state: Mapping[str, Any]) -> bool:
    """Whether this scan may use a model."""
    path = state.get("chrome_extension_path")
    return (
        state.get("scan_source") == STORE_SCAN
        and isinstance(path, str)
        and (is_chrome_extension_store_url(path) or is_chrome_extension_id(path))
    )


@contextmanager
def model_calls(state: Mapping[str, Any]) -> Iterator[bool]:
    """Permit model calls inside the block when the scan allows them."""
    if not model_calls_allowed(state):
        yield False
        return
    with permit_model_calls():
        yield True
