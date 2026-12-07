"""Inventory of executable code in an extension package.

Static analysis can only claim complete coverage when it accounts for every
piece of code the package can run. This module lists that code without running
anything:

- JavaScript and WebAssembly files, by extension;
- inline scripts, inline event handlers and ``javascript:`` URLs in packaged HTML;
- local files loaded as scripts from HTML, the manifest, ``importScripts``,
  module imports, workers and ``chrome.scripting``, whatever their extension.

A reference the inventory cannot resolve (a computed argument, a bare module
name, a script the manifest declares but the package lacks) or a remote script
is recorded as unaccounted code, which keeps coverage partial. A page or script
that names a file the package does not contain is different: nothing can load
from that name, so it is listed as absent and is not counted, unless the package
has a service worker ``fetch`` handler that could answer the request. So is anything the
inventory could not look inside: a page or script that is too large or cannot
be read, an archive whose entry names are ambiguous, and an archive packed
inside the package (it is not opened).

Bump ``INVENTORY_VERSION`` whenever the inventory can find code it missed before.
Scoring treats coverage recorded by an older inventory as unconfirmed.
"""

from __future__ import annotations

import logging
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import unquote

from bs4 import BeautifulSoup

logger = logging.getLogger(__name__)

# 3: HTML is parsed from bytes (so UTF-16 pages are read), unreadable or oversize
#    files and ambiguous archive entries are unaccounted code.
# 4: an archive inside the package (ZIP, CRX, gzip, 7z, RAR, xz, bzip2, tar,
#    recognised by content, whatever the file is called) is unaccounted code.
# 5: a reference from a page or script to a file the package does not contain
#    is absent, not unaccounted, unless a service worker fetch handler could
#    answer it. A path that climbs above the package root is resolved from the
#    root, as the browser does. A missing path whose file name exists elsewhere
#    in the package counts that file as code.
INVENTORY_VERSION = 5

SCRIPT_SUFFIXES = frozenset({".js", ".mjs", ".cjs"})
CODE_SUFFIXES = SCRIPT_SUFFIXES | {".wasm"}
HTML_SUFFIXES = frozenset({".html", ".htm", ".xhtml"})

# <script type> values a browser executes. Anything else (JSON, templates) is data.
_SCRIPT_TYPES = frozenset({
    "", "module", "text/javascript", "application/javascript", "text/ecmascript",
    "application/ecmascript", "application/x-javascript", "application/x-ecmascript",
    "text/x-javascript", "text/x-ecmascript", "text/jscript", "text/livescript",
})
_URL_ATTRIBUTES = ("href", "src", "action", "formaction", "data")
_TRIVIAL_JS_URLS = frozenset({"", ";", "void(0)", "void(0);", "void 0", "void 0;"})
_MAX_TEXT_BYTES = 20 * 1024 * 1024

# Leading bytes of container formats that can carry files the scan never sees.
_ARCHIVE_SIGNATURES = (
    (b"PK\x03\x04", "ZIP"),
    (b"PK\x05\x06", "ZIP"),
    (b"PK\x07\x08", "ZIP"),
    (b"Cr24", "CRX"),
    (b"\x1f\x8b\x08", "gzip"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "RAR"),
    (b"\xfd7zXZ\x00", "xz"),
)
_BZIP2 = re.compile(rb"BZh[1-9]1AY&SY")
_TAR_MAGIC_OFFSET = 257
_ARCHIVE_HEAD_BYTES = _TAR_MAGIC_OFFSET + 5


def archive_kind(head: bytes) -> Optional[str]:
    """Name the archive format these leading bytes belong to, if any."""
    for signature, kind in _ARCHIVE_SIGNATURES:
        if head.startswith(signature):
            return kind
    if _BZIP2.match(head):
        return "bzip2"
    if head[_TAR_MAGIC_OFFSET:_TAR_MAGIC_OFFSET + 5] == b"ustar":
        return "tar"
    return None

# A service worker that handles fetch events can answer a request for a script
# the package does not contain.
_FETCH_HANDLER = re.compile(r"""addEventListener\s*\(\s*['"`]fetch['"`]|\bonfetch\s*=""")
_STRING = re.compile(r"""'((?:\\.|[^'\\\n])*)'|"((?:\\.|[^"\\\n])*)"|`([^`$\\]*)`""")
_IMPORT_SCRIPTS = re.compile(r"\bimportScripts\s*\(([^)]*)\)")
_WORKER = re.compile(r"\bnew\s+(?:Shared)?Worker\s*\(\s*([^,)]*)")
_DYNAMIC_IMPORT = re.compile(r"(?<![\w$.])import\s*\(\s*([^,)]*)")
_STATIC_IMPORT = re.compile(
    r"""(?:^|[;\n}])\s*(?:import|export)\b[^;'"`()]*?\bfrom\s*(['"])([^'"\n]+)\1"""
    r"""|(?:^|[;\n}])\s*import\s*(['"])([^'"\n]+)\3"""
)
_SCRIPTING_CALL = re.compile(r"\b(?:executeScript|registerContentScripts|updateContentScripts)\b")
_SCRIPTING_FILES = re.compile(r"\b(?:files|js)\s*:\s*(\[[^\]]*\]|[A-Za-z_$][\w$.]*)")
_LEGACY_FILE = re.compile(r"\bfile\s*:\s*([^,}\n]+)")


@dataclass
class CodeInventory:
    """Executable code found in a package, keyed by package-relative path or label."""

    files: Set[str] = field(default_factory=set)
    inline: List[str] = field(default_factory=list)
    unresolved: List[str] = field(default_factory=list)
    # References from pages and scripts to files the package does not contain.
    # Nothing loads from them, so they are reported but not counted as code.
    absent: List[str] = field(default_factory=list)
    remote: List[str] = field(default_factory=list)
    unreadable: List[str] = field(default_factory=list)
    archive_anomalies: List[str] = field(default_factory=list)
    nested_archives: List[str] = field(default_factory=list)

    @property
    def unaccounted(self) -> List[str]:
        """Code that no file-based scan can cover."""
        return sorted(
            set(self.inline) | set(self.unresolved) | set(self.remote)
            | set(self.unreadable) | set(self.archive_anomalies) | set(self.nested_archives)
        )

    @property
    def total(self) -> int:
        return len(self.files) + len(self.unaccounted)


def _read_bytes(path: Path) -> Tuple[Optional[bytes], str]:
    """Return a file's bytes, or None and the reason it could not be inspected."""
    try:
        if path.stat().st_size > _MAX_TEXT_BYTES:
            return None, f"larger than {_MAX_TEXT_BYTES // (1024 * 1024)} MB"
        return path.read_bytes(), ""
    except OSError:
        return None, "could not be read"


def _script_text(data: bytes) -> str:
    """Decode a script by its byte-order mark, as a browser does, else as UTF-8."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="ignore")
    return data.decode("utf-8-sig", errors="ignore")


def _literals(arguments: str) -> Tuple[List[str], bool]:
    """Return the string literals in an argument list and whether anything else is there."""
    values = [next(group for group in match.groups() if group is not None)
              for match in _STRING.finditer(arguments)]
    rest = _STRING.sub("", arguments)
    computed = bool(re.sub(r"[\s,\[\]]", "", rest))
    return values, computed


class _Builder:
    def __init__(self, root: Path):
        self.root = root
        self.inventory = CodeInventory()
        self._queue: List[str] = []
        self._read: Set[str] = set()
        # (message, file name) of references to files missing from the package.
        self._missing: List[Tuple[str, str]] = []
        self._answers_requests = False

    # -- path resolution ------------------------------------------------------

    def _rel(self, path: Path) -> Optional[str]:
        try:
            return path.resolve().relative_to(self.root).as_posix()
        except (OSError, RuntimeError, ValueError):
            return None

    def resolve(
        self,
        reference: str,
        base_dir: str,
        source: str,
        *,
        bare_ok: bool = True,
        declared: bool = False,
    ) -> None:
        """Record a script reference made from ``source`` relative to ``base_dir``.

        ``declared`` marks a manifest entry: the browser requires that file, so a
        missing one stays unaccounted.
        """
        value = reference.strip()
        lowered = value.lower()
        if not value:
            self.inventory.unresolved.append(f"{source}: empty script reference")
            return
        if lowered.startswith(("http:", "https:", "//", "ftp:")):
            self.inventory.remote.append(f"{source}: {value[:200]}")
            return
        if lowered.startswith(("data:", "blob:", "javascript:")):
            self.inventory.unresolved.append(f"{source}: {value[:40]} script")
            return
        if lowered.startswith("chrome-extension://"):
            value = "/" + value.split("/", 3)[3] if value.count("/") >= 3 else "/"
        elif not bare_ok and not value.startswith(("./", "../", "/")):
            self.inventory.unresolved.append(f"{source}: unresolved module '{value[:100]}'")
            return
        path = unquote(value.split("#", 1)[0].split("?", 1)[0])
        joined = path.lstrip("/") if path.startswith("/") else posixpath.join(base_dir, path)
        normalized = posixpath.normpath(joined) if joined else "."
        outside = normalized.startswith("../") or normalized in (".", "..")
        if outside and declared:
            self.inventory.unresolved.append(f"{source}: '{value[:100]}' is outside the package")
            return
        if outside:
            # A URL cannot climb above its origin: the browser drops the extra "..".
            normalized = posixpath.normpath("/" + joined).lstrip("/") or "."
        target = self.root / normalized
        rel = self._rel(target) if target.is_file() else None
        if rel is not None:
            self.add_file(rel)
            return
        message = f"{source}: '{value[:100]}' is not in the package"
        if declared:
            self.inventory.unresolved.append(message)
        else:
            self._missing.append((message, posixpath.basename(normalized)))

    def _settle_missing(self, package_files: List[Path]) -> None:
        """Decide what each reference to a missing file means.

        The path a script is resolved against is a guess (a worker resolves
        against its page, not its file), so a missing path whose file name exists
        elsewhere in the package counts that file as code. Otherwise the file is
        absent, unless a fetch handler could answer for it.
        """
        by_name: Dict[str, List[str]] = {}
        for path in package_files:
            by_name.setdefault(path.name, []).append(self._rel(path))
        missing, self._missing = self._missing, []
        for message, name in missing:
            same_name = by_name.get(name) if name not in ("", ".", "..") else None
            if same_name:
                for rel in same_name:
                    self.add_file(rel)
            elif self._answers_requests:
                self.inventory.unresolved.append(message)
            else:
                self.inventory.absent.append(message)

    def add_file(self, rel: str) -> None:
        if rel not in self.inventory.files:
            self.inventory.files.add(rel)
        if rel not in self._read:
            self._queue.append(rel)

    # -- sources ----------------------------------------------------------------

    def manifest(self, manifest: Dict) -> None:
        background = manifest.get("background") or {}
        if isinstance(background, dict):
            worker = background.get("service_worker")
            if worker is not None:
                self.resolve(str(worker), "", "manifest background.service_worker", declared=True)
            for script in background.get("scripts") or []:
                self.resolve(str(script), "", "manifest background.scripts", declared=True)
        for entry in manifest.get("content_scripts") or []:
            if isinstance(entry, dict):
                for script in entry.get("js") or []:
                    self.resolve(str(script), "", "manifest content_scripts.js", declared=True)

    def html(self, rel: str, markup, label: Optional[str] = None) -> None:
        """Inventory a page. ``markup`` is bytes so the parser detects the encoding."""
        source = label or rel
        base_dir = posixpath.dirname(rel)
        soup = BeautifulSoup(markup, "html.parser")
        scripts = handlers = urls = 0
        for tag in soup.find_all(True):
            if tag.name == "script":
                kind = str(tag.get("type") or "").split(";")[0].strip().lower()
                if kind not in _SCRIPT_TYPES:
                    continue
                if tag.get("src") is not None:
                    self.resolve(str(tag["src"]), base_dir, source)
                elif tag.get_text().strip():
                    scripts += 1
                    self.inventory.inline.append(f"{source}#inline-script-{scripts}")
            if tag.name == "link" and "modulepreload" in (tag.get("rel") or []) and tag.get("href"):
                self.resolve(str(tag["href"]), base_dir, source)
            for name, value in tag.attrs.items():
                if not isinstance(value, str):
                    continue
                if name.lower().startswith("on") and value.strip():
                    handlers += 1
                    self.inventory.inline.append(f"{source}#{name.lower()}-handler-{handlers}")
                elif name.lower() in _URL_ATTRIBUTES and value.strip().lower().startswith("javascript:"):
                    code = value.strip()[len("javascript:"):].strip().lower()
                    if code not in _TRIVIAL_JS_URLS:
                        urls += 1
                        self.inventory.inline.append(f"{source}#javascript-url-{urls}")
            if tag.name == "iframe" and isinstance(tag.get("srcdoc"), str):
                self.html(rel, tag["srcdoc"], f"{source}#srcdoc")

    def script(self, rel: str, text: str) -> None:
        base_dir = posixpath.dirname(rel)
        if _FETCH_HANDLER.search(text):
            self._answers_requests = True

        def literal_args(arguments: str, what: str, *, root_relative: bool = False) -> None:
            values, computed = _literals(arguments)
            if computed:
                # String pieces of a computed path are fragments, not file names.
                self.inventory.unresolved.append(f"{rel}: {what} with a computed path")
                return
            for value in values:
                self.resolve(value, "" if root_relative else base_dir, rel)

        for match in _IMPORT_SCRIPTS.finditer(text):
            literal_args(match.group(1), "importScripts()")
        for match in _WORKER.finditer(text):
            literal_args(match.group(1), "Worker()")
        for match in _DYNAMIC_IMPORT.finditer(text):
            values, computed = _literals(match.group(1))
            if computed:
                self.inventory.unresolved.append(f"{rel}: import() with a computed path")
                continue
            for value in values:
                self.resolve(value, base_dir, rel, bare_ok=False)
        for match in _STATIC_IMPORT.finditer(text):
            self.resolve(match.group(2) or match.group(4), base_dir, rel, bare_ok=False)
        if _SCRIPTING_CALL.search(text):
            for match in _SCRIPTING_FILES.finditer(text):
                literal_args(match.group(1), "chrome.scripting file list", root_relative=True)
        if re.search(r"\btabs\s*\.\s*executeScript\b", text):
            for match in _LEGACY_FILE.finditer(text):
                literal_args(match.group(1), "tabs.executeScript file", root_relative=True)

    def nested_archive(self, path: Path) -> None:
        """Record a packaged file that is itself an archive. It is not opened."""
        rel = self._rel(path)
        try:
            with path.open("rb") as handle:
                head = handle.read(_ARCHIVE_HEAD_BYTES)
        except OSError:
            # A code or page file that cannot be read is reported where it is read.
            if path.suffix.lower() not in CODE_SUFFIXES | HTML_SUFFIXES:
                self.inventory.unreadable.append(f"{rel}: file could not be read")
            return
        kind = archive_kind(head)
        if kind:
            self.inventory.nested_archives.append(f"{rel}: {kind} archive not opened")

    # -- walk -------------------------------------------------------------------

    def run(self, manifest: Dict) -> CodeInventory:
        package_files = sorted(
            path for path in self.root.rglob("*") if path.is_file() and self._rel(path)
        )
        for path in package_files:
            suffix = path.suffix.lower()
            if suffix in CODE_SUFFIXES:
                self.add_file(self._rel(path))
            self.nested_archive(path)
        self.manifest(manifest)
        for path in package_files:
            if path.suffix.lower() in HTML_SUFFIXES:
                rel = self._rel(path)
                data, problem = _read_bytes(path)
                if data is None:
                    self.inventory.unreadable.append(f"{rel}: page {problem}")
                else:
                    self.html(rel, data)
        while self._queue or self._missing:
            while self._queue:
                rel = self._queue.pop()
                if rel in self._read:
                    continue
                self._read.add(rel)
                if not rel.lower().endswith(".wasm"):
                    data, problem = _read_bytes(self.root / rel)
                    if data is None:
                        self.inventory.unreadable.append(f"{rel}: script {problem}")
                    else:
                        self.script(rel, _script_text(data))
            # Settled once every script known so far is read, so a fetch handler
            # anywhere in the package has been seen. Files it adds are read next.
            self._settle_missing(package_files)
        if self._answers_requests and self.inventory.absent:
            self.inventory.unresolved.extend(self.inventory.absent)
            self.inventory.absent = []
        return self.inventory


def build_inventory(
    extension_dir: str, manifest: Optional[Dict], archive_anomalies: Iterable[str] = ()
) -> CodeInventory:
    """List the executable code in an extracted package.

    ``archive_anomalies`` are entry names the archive made ambiguous (see
    ``utils.extension.archive_anomalies``); the extracted files cannot show them.
    """
    root = Path(extension_dir).resolve()
    inventory = _Builder(root).run(manifest if isinstance(manifest, dict) else {})
    inventory.archive_anomalies = list(archive_anomalies)
    return inventory


def relative(paths: Iterable[str], extension_dir: str) -> Set[str]:
    """Package-relative POSIX paths for absolute or package-joined paths."""
    root = Path(extension_dir).resolve()
    result = set()
    for path in paths:
        try:
            result.add(Path(path).resolve().relative_to(root).as_posix())
        except (OSError, RuntimeError, ValueError):
            result.add(Path(path).name)
    return result
