"""What the privacy section of a Chrome Web Store page says about the item's data.

A developer states in the store's dashboard which types of data the item handles, and the
store shows the answer on the item's page in fixed sentences
(https://developer.chrome.com/docs/webstore/cws-dashboard-privacy). This reads those
sentences and nothing else: text that it does not know is recorded as not understood.
It is a record. No rule, gate or verdict reads it.
"""

from typing import Any, Dict, Optional

TYPES_DECLARED = "types_declared"  # The page lists the types of data the item handles.
NO_COLLECTION_STATED = "no_collection_stated"  # The page says that no data is collected or used.
EMPTY = "empty"  # The page was read and has no text in its privacy section.
NOT_UNDERSTOOD = "not_understood"  # The section has text, in other words than the two above.
NOT_READ = "not_read"  # There is no store page, or it could not be read.

# The types of data, by the names that the store's pages give them. The store's policy on
# user data describes them (https://developer.chrome.com/docs/webstore/program-policies/user-data-faq).
DATA_TYPES = {
    "Personally identifiable information": "personally_identifiable_information",
    "Health information": "health_information",
    "Financial and payment information": "financial_and_payment_information",
    "Authentication information": "authentication_information",
    "Personal communications": "personal_communications",
    "Location": "location",
    "Web history": "web_history",
    "User activity": "user_activity",
    "Website content": "website_content",
}

# The list of types stands between these two lines. The first one begins with the item's name.
_LIST_START = "handles the following:"
_LIST_END = "See details"
_NO_COLLECTION = "The developer has disclosed that it will not collect or use your data."
_NO_COLLECTION_LINES = (_NO_COLLECTION, _NO_COLLECTION + " To learn more, see the developer\u2019s")


def read(text: Any) -> Dict[str, Any]:
    """The record of a page that was read, from the text of its privacy section."""
    if text is None or text == "":
        return _record(EMPTY)
    if not isinstance(text, str):
        return _record(NOT_UNDERSTOOD)
    lines = [line.strip() for line in text.split("\n") if line.strip()]
    starts = [number for number, line in enumerate(lines) if line.endswith(_LIST_START)]
    none_collected = any(line in _NO_COLLECTION_LINES for line in lines)
    if none_collected and not starts:
        return _record(NO_COLLECTION_STATED)
    if len(starts) == 1 and not none_collected:
        named = _listed(lines[starts[0] + 1:])
        if named is not None:
            return _record(TYPES_DECLARED, [code for label, code in DATA_TYPES.items() if label in named])
    return _record(NOT_UNDERSTOOD)


def not_read() -> Dict[str, Any]:
    """The record of a scan without a store page that was read."""
    return _record(NOT_READ)


def _listed(lines: list) -> Optional[list]:
    """The labels up to the end of the list, or None when it is not a list of known types."""
    if _LIST_END not in lines:
        return None
    named = lines[: lines.index(_LIST_END)]
    known = named and all(label in DATA_TYPES for label in named) and len(set(named)) == len(named)
    return named if known else None


def _record(state: str, data_types: Optional[list] = None) -> Dict[str, Any]:
    return {"state": state, "data_types": data_types or []}
