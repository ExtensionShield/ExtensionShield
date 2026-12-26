"""Whether an extension's manifest reaches a site, worked out in one place.

A site is a host and every host under it. The answer lists the manifest keys that
reach it. A pattern that names the site is kept apart from a wider one that only
takes it in with others, such as <all_urls>.

Patterns are read as Chrome reads them:
https://developer.chrome.com/docs/extensions/develop/concepts/match-patterns
https://developer.chrome.com/docs/extensions/reference/manifest/content-scripts
and, for the form of a host, Chromium's extensions/common/url_pattern.cc and
url/url_canon_host.cc.
"""

import re
import unicodedata
from typing import Any, Dict, Iterator, List, NamedTuple, Optional, Set, Tuple
from urllib.parse import unquote

NAMED = "named"
COVERED = "covered"

# <scheme>://<host>:<port>/<path>. Only web pages count: a file pattern reaches no site.
_PATTERN = re.compile(r"(\*|https?)://([^/:]+)(?::(\d+|\*))?(/.*)", re.DOTALL)
_HOST_NAME = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")
# A host name has at most 253 characters. Each can be written as four escaped bytes.
_LONGEST_HOST = 253 * len("%f0%9d%90%ae")


class _Pattern(NamedTuple):
    scheme: str
    name: str
    wildcard: bool  # every host under the name too; with no name, every host
    port: str
    path: str


def _canonical(host: str) -> str:
    """The form Chrome compares: plain lower-case letters, no escapes, no dot at the end."""
    for _ in range(2):  # an escape can itself be written in other letters
        host = unicodedata.normalize("NFKC", unquote(host))
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            break
    return host.lower().rstrip(".")


def _parse(pattern: Any) -> Optional[_Pattern]:
    """The pattern's parts, or None when it is not a pattern for web pages."""
    if pattern == "<all_urls>":
        pattern = "*://*/*"
    match = _PATTERN.fullmatch(pattern) if isinstance(pattern, str) else None
    if match is None or len(match[2]) > _LONGEST_HOST:
        return None
    scheme, host, port, path = match.groups()
    # A wildcard is the whole host, or comes first and is followed by a dot.
    wildcard = host == "*" or host.startswith("*.")
    name = "" if host == "*" else _canonical(host[2:] if wildcard else host)
    if host != "*" and not _HOST_NAME.fullmatch(name):
        return None
    return _Pattern(scheme, name, wildcard, port or "*", path)


def _is_under(host: str, parent: str) -> bool:
    return host == parent or host.endswith(f".{parent}")


def _covers(pattern: _Pattern, site: str) -> bool:
    return pattern.wildcard and (not pattern.name or _is_under(site, pattern.name))


def pattern_reach(pattern: Any, site: str) -> Optional[str]:
    """NAMED, COVERED, or None when the pattern matches no page of the site."""
    parsed = _parse(pattern)
    if parsed is None:
        return None
    if parsed.name and _is_under(parsed.name, site):
        return NAMED
    return COVERED if _covers(parsed, site) else None


def _leaves_out(pattern: Any, site: str) -> bool:
    """Whether an exclude_matches pattern takes in every page of the site."""
    parsed = _parse(pattern)
    return (
        parsed is not None
        and (parsed.scheme, parsed.port, parsed.path) == ("*", "*", "/*")
        and _covers(parsed, site)
    )


def _listed(source: Any, key: str) -> List[Any]:
    value = source.get(key) if isinstance(source, dict) else None
    return value if isinstance(value, list) else []


def _patterns_by_key(manifest: Dict[str, Any]) -> Iterator[Tuple[str, List[Any], List[Any]]]:
    """Each manifest key that lists hosts, with its patterns and the ones it leaves out."""
    # Version 2 lists host patterns among the permissions. One left there in
    # version 3 counts too.
    for host_key, version_2_key in (
        ("host_permissions", "permissions"),
        ("optional_host_permissions", "optional_permissions"),
    ):
        yield host_key, _listed(manifest, host_key) + _listed(manifest, version_2_key), []
    for script in _listed(manifest, "content_scripts"):
        yield "content_scripts", _listed(script, "matches"), _listed(script, "exclude_matches")
    # The other way round: pages of the site may send messages to the extension.
    yield "externally_connectable", _listed(manifest.get("externally_connectable"), "matches"), []


def site_reach(manifest: Dict[str, Any], site: str) -> Dict[str, List[str]]:
    """The manifest keys that name the site, and those that only cover it."""
    named: Set[str] = set()
    covered: Set[str] = set()
    for key, patterns, left_out in _patterns_by_key(manifest):
        if any(_leaves_out(pattern, site) for pattern in left_out):
            continue
        reach = {pattern_reach(pattern, site) for pattern in patterns}
        if NAMED in reach:
            named.add(key)
        elif COVERED in reach:
            covered.add(key)
    return {"named_in": sorted(named), "covered_in": sorted(covered - named)}
