"""Which files the data-flow rules run over (core/analyzers/sast.py).

The content and background scripts the manifest declares, and the scripts its
popup and options pages load by script tag. Module imports are not followed.
"""

import os
import posixpath
import re
from pathlib import Path
from typing import Dict, List, Set

from bs4 import BeautifulSoup

from extension_shield.core.analyzers.code_inventory import _SCRIPT_TYPES as SCRIPT_TYPES

_URL_SCHEME = re.compile(r"[a-z][a-z0-9+.-]*:|//", re.I)


def flow_targets(
    files: List[str], declared: List[str], extension_dir: str, manifest: Dict
) -> List[str]:
    """The scanned ``files`` that are declared scripts or scripts a popup or options page loads.

    ``declared`` are the manifest's content and background scripts, as the
    analyzer lists them.
    """
    named = {os.path.normpath(path) for path in declared}
    named |= {
        os.path.normpath(os.path.join(extension_dir, rel))
        for rel in page_scripts(extension_dir, manifest)
    }
    return [path for path in files if os.path.normpath(path) in named]


def page_scripts(extension_dir: str, manifest: Dict) -> Set[str]:
    """Package paths of the scripts the popup and options pages load by script tag."""
    root = Path(extension_dir).resolve()
    scripts = set()
    for page in _pages(manifest):
        rel = package_path(re.split(r"[?#]", page)[0])
        try:
            path = (root / rel).resolve()
            if not rel or not path.is_relative_to(root) or not path.is_file():
                continue
            soup = BeautifulSoup(path.read_bytes(), "html.parser")
        except (OSError, RuntimeError, ValueError):
            continue
        for tag in soup.find_all("script", src=True):
            kind = str(tag.get("type") or "").split(";", maxsplit=1)[0].strip().lower()
            src = re.split(r"[?#]", str(tag["src"]).strip())[0]
            if kind not in SCRIPT_TYPES or not src or _URL_SCHEME.match(src):
                continue
            base = "" if src.startswith("/") else posixpath.dirname(rel)
            scripts.add(package_path(posixpath.join(base, src)))
    scripts.discard("")
    return scripts


def _pages(manifest: Dict) -> Set[str]:
    """The popup and options pages, from a raw or a parsed manifest."""
    pages = set()
    for key in ("action", "browser_action", "page_action"):
        entry = manifest.get(key)
        if isinstance(entry, dict) and isinstance(entry.get("default_popup"), str):
            pages.add(entry["default_popup"])
    options_ui = manifest.get("options_ui")
    if isinstance(options_ui, dict) and isinstance(options_ui.get("page"), str):
        pages.add(options_ui["page"])
    if isinstance(manifest.get("options_page"), str):
        pages.add(manifest["options_page"])
    return pages


def package_path(path: str) -> str:
    """A path in the package with "." and ".." settled as a browser settles a URL path."""
    return posixpath.normpath("/" + str(path).replace("\\", "/")).lstrip("/")


def file_size(path: str) -> int:
    """The file's size in bytes, or 0 when it cannot be read."""
    try:
        return os.path.getsize(path)
    except OSError:
        return 0
