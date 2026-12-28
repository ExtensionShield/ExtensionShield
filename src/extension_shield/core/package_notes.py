"""Notes about a package: what a rule on trial found in it, recorded and not judged.

A note holds the rule's id, how often it matched and the first examples. It is stored
with the scan's facts. No rule, gate or verdict reads it (ADR 0008, §2.10). Each id has
a row in docs/rules/register.yaml.

Request rules tell Chrome to block, redirect or change requests without any script of
the extension running. The manifest names the files that hold them:
https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest
The files are strangers' files. They are read only inside the package and up to a size,
and one that cannot be read gives a note that says so.

A manifest can also put its own search engine, homepage and start page in place of the
user's, and its own page in place of the new tab page:
https://developer.chrome.com/docs/extensions/reference/manifest/chrome-settings-override
https://developer.chrome.com/docs/extensions/develop/ui/override-chrome-pages
"""

import json
from pathlib import Path
from typing import Any, Dict, List

REDIRECT_TO_ADDRESS = "request_rules.redirect_to_address"
REDIRECT_TO_OWN_FILE = "request_rules.redirect_to_own_file"
SECURITY_HEADER_REMOVED = "request_rules.security_header_removed"
NOT_READ = "request_rules.not_read"
SEARCH_CHANGED = "settings.search_changed"
HOMEPAGE_CHANGED = "settings.homepage_changed"
START_PAGE_CHANGED = "settings.start_page_changed"
NEW_TAB_CHANGED = "settings.new_tab_changed"
TRIAL_RULES = (
    REDIRECT_TO_ADDRESS, REDIRECT_TO_OWN_FILE, SECURITY_HEADER_REMOVED, NOT_READ,
    SEARCH_CHANGED, HOMEPAGE_CHANGED, START_PAGE_CHANGED, NEW_TAB_CHANGED,
)  # fmt: skip

MAX_EXAMPLES = 20
MAX_TEXT = 200
MAX_RULE_FILES = 100  # as many as Chrome lets a manifest name
MAX_RULE_FILE_BYTES = 10 * 1024 * 1024
MAX_RULE_BYTES = 32 * 1024 * 1024  # all rule files of one package together

# Response headers that protect a site's pages, from Google's list:
# https://web.dev/articles/security-headers. The cross-origin sharing headers on that list
# are left out: they allow access, so removing one takes it away.
SECURITY_HEADERS = frozenset({
    "content-security-policy",
    "cross-origin-embedder-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
})  # fmt: skip


class _NotRead(Exception):
    """Why a rule file was not read."""


class _Notes:
    """Counts what each rule finds and keeps the first examples."""

    def __init__(self) -> None:
        self._by_rule: Dict[str, Dict[str, Any]] = {}

    def add(self, rule_id: str, **example: Any) -> None:
        """Count one match, and keep it as an example while there is room."""
        note = self._by_rule.setdefault(rule_id, {"rule_id": rule_id, "count": 0, "examples": []})
        note["count"] += 1
        if len(note["examples"]) < MAX_EXAMPLES:
            note["examples"].append({key: _short(value) for key, value in example.items()})

    def listed(self) -> List[Dict[str, Any]]:
        """One note for each rule that matched, in the order of their ids."""
        return [self._by_rule[rule_id] for rule_id in sorted(self._by_rule)]


def package_notes(extension_dir: str, manifest: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every note about the unpacked package, from the manifest summary and the files it names."""
    notes = _Notes()
    _note_request_rules(notes, Path(extension_dir).resolve(), manifest)
    _note_changed_settings(notes, manifest)
    return notes.listed()


def _short(value: Any) -> Any:
    """A value from the package, small enough to store: a number, or short text that prints."""
    if value is None or isinstance(value, bool) or (isinstance(value, int) and abs(value) < 2**31):
        return value
    text = value if isinstance(value, str) else json.dumps(value)
    return "".join(character for character in text[:MAX_TEXT] if character.isprintable())


def _note_request_rules(notes: _Notes, root: Path, manifest: Dict[str, Any]) -> None:
    left = MAX_RULE_BYTES
    for number, (name, enabled) in enumerate(_rule_files(manifest).items()):
        try:
            if number >= MAX_RULE_FILES:
                raise _NotRead("too many files")
            content = _rule_file(root, name, min(left, MAX_RULE_FILE_BYTES))
            left -= len(content)
            rules = json.loads(content.decode("utf-8-sig"))
            if not isinstance(rules, list):
                raise _NotRead("not a list of rules")
            for rule in rules:
                _note_rule(notes, rule, file=name, enabled=enabled)
        except _NotRead as exc:
            notes.add(NOT_READ, file=name, reason=str(exc))
        except Exception:  # not text, not JSON or nested too deep: the scan goes on
            notes.add(NOT_READ, file=name, reason="broken")


def _rule_files(manifest: Dict[str, Any]) -> Dict[str, bool]:
    """The rule files the manifest names, and whether Chrome applies each from the start."""
    resources = _object(manifest, "declarative_net_request").get("rule_resources")
    files: Dict[str, bool] = {}
    for resource in resources if isinstance(resources, list) else []:
        name = resource.get("path") if isinstance(resource, dict) else None
        if isinstance(name, str):
            files[name] = files.get(name, False) or resource.get("enabled") is True
    return files


def _rule_file(root: Path, name: str, limit: int) -> bytes:
    # Chrome reads the path from the extension's folder and drops a slash at the start.
    path = (root / name.removeprefix("/")).resolve()
    if not path.is_relative_to(root):
        raise _NotRead("outside the package")
    if not path.is_file():
        raise _NotRead("missing")
    if path.stat().st_size > limit:
        raise _NotRead("too big")
    return path.read_bytes()


def _note_rule(notes: _Notes, rule: Any, **where: Any) -> None:
    action = rule.get("action") if isinstance(rule, dict) else None
    if not isinstance(action, dict):
        return
    where["rule"] = rule.get("id")
    if action.get("type") == "redirect" and isinstance(action.get("redirect"), dict):
        target = action["redirect"]
        address = _other_address(target)
        if address:
            notes.add(REDIRECT_TO_ADDRESS, to=address, **where)
        elif target.get("extensionPath"):
            notes.add(REDIRECT_TO_OWN_FILE, to=target["extensionPath"], **where)
    elif action.get("type") == "modifyHeaders" and isinstance(action.get("responseHeaders"), list):
        removed = SECURITY_HEADERS.intersection(
            str(change.get("header")).lower()
            for change in action["responseHeaders"]
            if isinstance(change, dict) and change.get("operation") == "remove"
        )
        if removed:
            notes.add(SECURITY_HEADER_REMOVED, headers=", ".join(sorted(removed)), **where)


def _other_address(target: Dict[str, Any]) -> Any:
    """Where a redirect leads, when that is another address.

    A data: address holds the answer itself. A transform changes parts of the request's
    own address, and leads elsewhere only when it sets a host.
    """
    address = target.get("url") or target.get("regexSubstitution")
    if address:
        return None if str(address).lower().startswith("data:") else address
    transform = target.get("transform")
    return transform if isinstance(transform, dict) and transform.get("host") else None


def _note_changed_settings(notes: _Notes, manifest: Dict[str, Any]) -> None:
    settings = _object(manifest, "chrome_settings_overrides")
    search = _object(settings, "search_provider")
    # A provider that is not the default is one more engine beside the user's own.
    if search.get("is_default") is True:
        notes.add(SEARCH_CHANGED, name=search.get("name"), to=search.get("search_url"))
    if settings.get("homepage"):
        notes.add(HOMEPAGE_CHANGED, to=settings["homepage"])
    pages = settings.get("startup_pages")
    for page in pages if isinstance(pages, list) else []:
        notes.add(START_PAGE_CHANGED, to=page)
    new_tab = _object(manifest, "chrome_url_overrides").get("newtab")
    if new_tab:
        notes.add(NEW_TAB_CHANGED, to=new_tab)


def _object(parent: Dict[str, Any], key: str) -> Dict[str, Any]:
    value = parent.get(key)
    return value if isinstance(value, dict) else {}
