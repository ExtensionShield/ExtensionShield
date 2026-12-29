"""Inventory of executable code in an extension package.

Static analysis can only claim complete coverage when it accounts for every
piece of code the package can run. This module lists that code without running
anything:

- JavaScript and WebAssembly files, by extension;
- any other packaged file whose text could run as a script, whatever its name;
- inline scripts, inline event handlers and ``javascript:`` URLs in packaged HTML;
- local files loaded as scripts from HTML, the manifest, ``importScripts``,
  module imports, workers and ``chrome.scripting``, whatever their extension.

A reference the inventory cannot resolve (a computed argument, a bare module
name, a name too long to be a file's, a script the manifest declares but the
package lacks) or a remote script is recorded as unaccounted code, which keeps
coverage partial. A computed path is
resolved in two cases only: its whole value can be read from the text
(``script_paths``), or it is a ``chrome.scripting`` file whose known start and
end leave it nothing but packaged scripts to name. A page or script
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

import codecs
import json
import logging
import posixpath
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, NamedTuple, Optional, Set, Tuple
from urllib.parse import unquote

from bs4 import BeautifulSoup

from extension_shield.core.analyzers import script_paths, script_syntax
from extension_shield.core.analyzers.script_paths import ScriptPath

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
# 6: a script path built in the source is read where the text fixes its value:
#    literals joined with "+", both sides of "? :", runtime.getURL and new URL
#    around them, {file: x} in a file list. A chrome.scripting file with an
#    unknown part is covered when it starts in a known folder and ends in a
#    script extension. Text that cannot be a call or a property name
#    ("import(...)" in a message, "file://" in a string, a method called
#    import) is not a reference. A reference from a page or script is looked
#    up as the browser reads it: without the control characters, tabs and
#    line breaks a URL drops, with "/" for a backslash, and by a file name
#    compared without case. A name too long to be a file's is unaccounted.
# 7: a packaged file of any name is code when its text could run as a script:
#    UTF-8 text (or UTF-16 with a byte-order mark) that is not empty, not JSON,
#    does not start with markup ("<" other than "<!--") and has no certain
#    syntax error. Such a file is scanned as a script and its references are
#    followed.
INVENTORY_VERSION = 7

# Where a script runs: in the background, in the pages a person visits, in a page of
# the extension, or in a place the package does not say.
BACKGROUND, CONTENT, PAGE, UNSAID = "background", "content", "page", "unsaid"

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
# Distinct chrome.scripting patterns looked up in one package. Each look-up
# goes through every packaged file. Past this many a pattern stays unaccounted.
_MAX_PATTERNS = 200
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
# Each of these ends on the "(" of the call.
_IMPORT_SCRIPTS = re.compile(r"\bimportScripts\s*\(")
_WORKER = re.compile(r"\bnew\s+(?:Shared)?Worker\s*\(")
_DYNAMIC_IMPORT = re.compile(r"(?<![\w$.])import\s*\(")
# ``import(x) {`` on one line defines a method called import; it loads nothing.
_METHOD_BODY = re.compile(r"[ \t]*\{")
# A static import or export names its module in the first quoted text after the
# keyword: ``import x from "m"``, ``export * from "m"``, ``import "m"``.
_MODULE_KEYWORD = re.compile(r"(?:import|export)\b")
_CLAUSE_END = re.compile(r"""[;'"`()]""")
_FROM = re.compile(r"\bfrom")
_QUOTED = re.compile(r"""(['"])([^'"\n]+)\1""")


def _static_imports(text: str) -> Iterable[str]:
    """The module named by each static import or export statement in ``text``.

    A statement starts the text, or follows ";", "}" or a line break. Every
    character is read a fixed number of times, so the time grows with the
    length of the text and nothing else.
    """
    done = 0  # end of the last statement found
    stop = -1  # the first of ; ' " ` ( ) after a keyword, shared by the keywords before it
    blank = quoted = named_from = None
    for keyword in _MODULE_KEYWORD.finditer(text):
        start, end = keyword.span()
        if start < done:
            continue
        first, line_break = start, False
        while first > done and text[first - 1].isspace():
            first -= 1
            line_break = line_break or text[first] == "\n"
        if not (first == 0 or line_break or text[first - 1] in ";}"):
            continue
        if stop < end:
            found = _CLAUSE_END.search(text, end)
            stop = found.start() if found else len(text)
            blank = stop
            while blank > end and text[blank - 1].isspace():
                blank -= 1
            quoted = _QUOTED.match(text, stop)
            named_from = blank - 4 > end and _FROM.match(text, blank - 4) is not None
        if quoted is None:
            continue
        if (named_from and blank - 4 > end) or (keyword.group() == "import" and blank == end):
            yield quoted.group(2)
            done = quoted.end()


_SCRIPTING_CALL = re.compile(r"\b(?:executeScript|registerContentScripts|updateContentScripts)\b")
# Each of these ends where the property value starts.
_SCRIPTING_FILES = re.compile(r"\b(?:files|js)\s*:\s*(?=[\[A-Za-z_$])")
_LEGACY_FILE = re.compile(r"\bfile\s*:\s*")
# The function an executeScript call is given: ``func``, or ``function`` in older code.
_SCRIPTING_FUNCTION = re.compile(r"""\bfunc\b|\bfunction['"]?\s*:""")


@dataclass
class CodeInventory:
    """Executable code found in a package, keyed by package-relative path or label."""

    files: Set[str] = field(default_factory=set)
    inline: List[str] = field(default_factory=list)
    unresolved: List[str] = field(default_factory=list)
    # References from pages and scripts to files the package does not contain.
    # Nothing loads from them, so they are reported but not counted as code.
    absent: List[str] = field(default_factory=list)
    # chrome.scripting paths with an unknown part, each as a pattern that names
    # only packaged scripts. Those scripts are in ``files`` already, so the
    # reference is reported but not counted.
    patterns: List[str] = field(default_factory=list)
    remote: List[str] = field(default_factory=list)
    unreadable: List[str] = field(default_factory=list)
    archive_anomalies: List[str] = field(default_factory=list)
    nested_archives: List[str] = field(default_factory=list)
    # Files in ``files`` counted only because their text could run as a script:
    # no script name, and nothing in the package names them.
    text_only: Set[str] = field(default_factory=set)
    # Where each file in ``files`` runs, from every reference that loads it.
    roles: Dict[str, Set[str]] = field(default_factory=dict)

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


def _is_file(path: Path) -> Optional[bool]:
    """Whether ``path`` is a file. None when the file system will not say: the
    name is longer than it allows, for one."""
    try:
        return stat.S_ISREG(path.stat().st_mode)
    except (FileNotFoundError, NotADirectoryError, ValueError):
        # Nothing by that name, or a name no file can have (a NUL in it).
        return False
    except OSError:
        return None


# How much of a file is read to tell text from binary before reading all of it.
_TEXT_SNIFF_BYTES = 64 * 1024
_LEADING_SPACE = re.compile(r"[\s\ufeff]*")


def _text_codec(data: bytes) -> str:
    return "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"


def _is_text_start(head: bytes) -> bool:
    """Whether the first bytes of a file decode as script text (the last
    character may be cut off)."""
    decoder = codecs.getincrementaldecoder(_text_codec(head))("strict")
    try:
        decoder.decode(head, final=False)
    except UnicodeDecodeError:
        return False
    return True


def could_run_as_script(data: bytes) -> bool:
    """Whether a packaged file could run as a script, whatever its name.

    A script loaded by file path is read as UTF-8 text, or as UTF-16 when it
    starts with a byte-order mark. Text that is empty runs nothing, JSON has no
    effect when run, no script can start with markup ("<", except the "<!--" a
    classic script reads as a comment), and text with a certain syntax error
    runs nothing (``script_syntax``). Any other text is code.
    """
    try:
        text = data.decode(_text_codec(data))
    except UnicodeDecodeError:
        return False
    start = text[_LEADING_SPACE.match(text).end():]
    if not start or (start.startswith("<") and not start.startswith("<!--")):
        return False
    try:
        json.loads(text)
    except ValueError:
        return not script_syntax.certainly_not_a_script(text)
    return False


def _script_text(data: bytes) -> str:
    """Decode a script by its byte-order mark, as a browser does, else as UTF-8."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="ignore")
    return data.decode("utf-8-sig", errors="ignore")


def _name_key(name: str) -> str:
    """A file name as Windows and macOS compare it: without case. Windows also
    drops dots and spaces from the end."""
    return name.casefold().rstrip(". ")


def _can_be_a_key(text: str, start: int) -> bool:
    """Whether the name at ``start`` can be a property name in an object.

    A property name follows "{", "," or space (or a comment). The same word in
    a string or a regular expression, as in "file://" or /^file:/, follows a
    quote or another character.
    """
    before = text[start - 1:start]
    return not before or before.isspace() or before in "{," or text[start - 2:start] == "*/"


class _Load(NamedTuple):
    """What a reference does with the script it names: run it in ``place``, or where ``by`` runs."""

    place: str = ""
    by: str = ""


class _Builder:
    def __init__(self, root: Path):
        self.root = root
        self.inventory = CodeInventory()
        self._queue: List[str] = []
        self._read: Set[str] = set()
        # (message, file name, load) of references to files missing from the package.
        self._missing: List[Tuple[str, str, _Load]] = []
        # The scripts each script loads into the place it runs in itself.
        self._loads: Dict[str, Set[str]] = {}
        # Scripts that inject a function into visited pages.
        self._inject_functions: Set[str] = set()
        self._background_page = ""
        self._answers_requests = False
        # Every packaged file, with its path as it compares without case.
        self._package: List[Tuple[str, str]] = []
        # (start, end) of each pattern looked up, and how many files it names.
        self._named: Dict[Tuple[str, str], int] = {}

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
        load: _Load,
        *,
        bare_ok: bool = True,
        declared: bool = False,
    ) -> None:
        """Record a script reference made from ``source`` relative to ``base_dir``.

        ``declared`` marks a manifest entry: the browser requires that file, so a
        missing one stays unaccounted.
        """
        stripped = reference.strip()
        value = stripped
        if not declared:
            value = script_paths.url_input(value)
        lowered = value.lower()
        if not value:
            self.inventory.unresolved.append(f"{source}: empty script reference")
            return
        if lowered.startswith(("http:", "https:", "//", "ftp:")):
            self.inventory.remote.append(f"{source}: {value[:200]}")
            return
        if lowered.startswith(("data:", "blob:", "filesystem:", "javascript:")):
            self.inventory.unresolved.append(f"{source}: {value[:40]} script")
            return
        if lowered.startswith("chrome-extension://"):
            value = "/" + value.split("/", 3)[3] if value.count("/") >= 3 else "/"
        elif not bare_ok and not stripped.startswith(("./", "../", "/")):
            self.inventory.unresolved.append(f"{source}: unresolved module '{stripped[:100]}'")
            return
        path = unquote(value.split("#", 1)[0].split("?", 1)[0])
        if not declared:
            # "%5C" is a backslash, which separates folders on Windows.
            path = path.replace("\\", "/")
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
        found = _is_file(target)
        if found is None:
            self.inventory.unresolved.append(f"{source}: '{value[:100]}' could not be looked up")
            return
        rel = self._rel(target) if found else None
        if rel is not None:
            self.load_file(rel, load)
            return
        message = f"{source}: '{value[:100]}' is not in the package"
        if declared:
            self.inventory.unresolved.append(message)
        else:
            self._missing.append((message, posixpath.basename(normalized), load))

    def _settle_missing(self, package_files: List[Path]) -> None:
        """Decide what each reference to a missing file means.

        The path a script is resolved against is a guess (a worker resolves
        against its page, not its file), so a missing path whose file name exists
        elsewhere in the package counts that file as code. Names are compared
        as ``_name_key`` has them. Otherwise the file is absent, unless a fetch
        handler could answer for it.
        """
        by_name: Dict[str, List[str]] = {}
        for path in package_files:
            by_name.setdefault(_name_key(path.name), []).append(self._rel(path))
        missing, self._missing = self._missing, []
        for message, name, load in missing:
            key = _name_key(name)
            same_name = by_name.get(key) if key else None
            if same_name:
                for rel in same_name:
                    self.load_file(rel, load)
            elif self._answers_requests:
                self.inventory.unresolved.append(message)
            else:
                self.inventory.absent.append(message)

    def add_file(self, rel: str, by_text: bool = False) -> None:
        if by_text:
            if rel not in self.inventory.files:
                self.inventory.text_only.add(rel)
        else:
            self.inventory.text_only.discard(rel)
        if rel not in self.inventory.files:
            self.inventory.files.add(rel)
        if rel not in self._read:
            self._queue.append(rel)

    def load_file(self, rel: str, load: _Load) -> None:
        """Count a file a reference names, and keep where that reference runs it."""
        self.add_file(rel)
        if load.place:
            self.inventory.roles.setdefault(rel, set()).add(load.place)
        else:
            self._loads.setdefault(load.by, set()).add(rel)

    def _settle_roles(self) -> None:
        """Give each script the places of the scripts that load it. A script that
        nothing with a known place loads runs in a place the package does not say."""
        for place in (BACKGROUND, CONTENT, PAGE):
            self._spread(place, self._scripts_in(place))
        self._spread(UNSAID, self.inventory.files - self.inventory.roles.keys())
        if self._inject_functions:
            # The function stands in the script that injects it, in one that script
            # loads, or in the background.
            self._spread(CONTENT, self._inject_functions | self._scripts_in(BACKGROUND))

    def _scripts_in(self, place: str) -> Set[str]:
        return {rel for rel, places in self.inventory.roles.items() if place in places}

    def _spread(self, place: str, scripts: Set[str]) -> None:
        """Add ``place`` to these scripts and to every script they load."""
        queue, done = list(scripts), set()
        while queue:
            rel = queue.pop()
            if rel not in done:
                done.add(rel)
                self.inventory.roles.setdefault(rel, set()).add(place)
                queue.extend(self._loads.get(rel, ()))

    # -- sources ----------------------------------------------------------------

    def manifest(self, manifest: Dict) -> None:
        background = manifest.get("background") or {}
        if isinstance(background, dict):
            load = _Load(BACKGROUND)
            worker = background.get("service_worker")
            if worker is not None:
                self.resolve(str(worker), "", "manifest background.service_worker", load, declared=True)
            for script in background.get("scripts") or []:
                self.resolve(str(script), "", "manifest background.scripts", load, declared=True)
            if isinstance(background.get("page"), str):
                page = re.split(r"[?#]", background["page"])[0]
                self._background_page = posixpath.normpath("/" + page).lstrip("/")
        for entry in manifest.get("content_scripts") or []:
            if isinstance(entry, dict):
                for script in entry.get("js") or []:
                    self.resolve(
                        str(script), "", "manifest content_scripts.js", _Load(CONTENT), declared=True
                    )

    def html(self, rel: str, markup, label: Optional[str] = None) -> None:
        """Inventory a page. ``markup`` is bytes so the parser detects the encoding."""
        source = label or rel
        load = _Load(BACKGROUND if rel == self._background_page else PAGE)
        base_dir = posixpath.dirname(rel)
        soup = BeautifulSoup(markup, "html.parser")
        scripts = handlers = urls = 0
        for tag in soup.find_all(True):
            if tag.name == "script":
                kind = str(tag.get("type") or "").split(";")[0].strip().lower()
                if kind not in _SCRIPT_TYPES:
                    continue
                if tag.get("src") is not None:
                    self.resolve(str(tag["src"]), base_dir, source, load)
                elif tag.get_text().strip():
                    scripts += 1
                    self.inventory.inline.append(f"{source}#inline-script-{scripts}")
            if tag.name == "link" and "modulepreload" in (tag.get("rel") or []) and tag.get("href"):
                self.resolve(str(tag["href"]), base_dir, source, load)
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
        # Bounds the time spent reading this file's calls. A call left unread
        # is recorded as a computed path.
        allowance = script_paths.Allowance(len(text))

        def loader(match, what: str, *, every_argument: bool = False, bare_ok: bool = True) -> None:
            call = script_paths.call_arguments(text, match.end() - 1, allowance)
            if call is None:
                self._urls(rel, None, what)
                return
            arguments, end = call
            if not arguments or not script_paths.starts_an_expression(arguments[0]):
                return
            if what == "import()" and _METHOD_BODY.match(text, end + 1):
                return
            self._urls(rel, arguments if every_argument else arguments[:1], what, bare_ok=bare_ok)

        for match in _IMPORT_SCRIPTS.finditer(text):
            loader(match, "importScripts()", every_argument=True)
        for match in _WORKER.finditer(text):
            loader(match, "Worker()")
        for match in _DYNAMIC_IMPORT.finditer(text):
            loader(match, "import()", bare_ok=False)
        for module in _static_imports(text):
            self.resolve(module, base_dir, rel, _Load(by=rel), bare_ok=False)
        if _SCRIPTING_CALL.search(text):
            if _SCRIPTING_FUNCTION.search(text):
                self._inject_functions.add(rel)
            for match in _SCRIPTING_FILES.finditer(text):
                if _can_be_a_key(text, match.start()):
                    value = script_paths.property_value(text, match.end(), allowance)
                    self._package_paths(
                        rel, value and script_paths.list_items(value), "chrome.scripting file list"
                    )
        if re.search(r"\btabs\s*\.\s*executeScript\b", text):
            for match in _LEGACY_FILE.finditer(text):
                if not _can_be_a_key(text, match.start()):
                    continue
                value = script_paths.property_value(text, match.end(), allowance)
                # Nothing after the colon: text, not a property.
                if value != []:
                    self._package_paths(rel, value and [value], "tabs.executeScript file")

    def _urls(self, rel: str, arguments, what: str, *, bare_ok: bool = True) -> None:
        """Record what importScripts, Worker or import() is given. They take URLs.

        Only a value known in full names a file. A known start and end are not
        enough here: a "?" or "#" in the unknown part would cut the end off.
        ``arguments`` is None when the call could not be read.
        """
        computed = arguments is None
        for argument in arguments or ():
            for value in script_paths.values(argument):
                if value.exact:
                    self.resolve(
                        value.start, posixpath.dirname(rel), rel, _Load(by=rel), bare_ok=bare_ok
                    )
                else:
                    computed = True
        if computed:
            self.inventory.unresolved.append(f"{rel}: {what} with a computed path")

    def _package_paths(self, rel: str, items, what: str) -> None:
        """Record the files chrome.scripting or tabs.executeScript is given.

        Chrome reads each as a file path under the package root, not as a URL.
        ``items`` is None when the value is not a list that could be read.
        """
        computed = items is None
        for item in items or ():
            for value in script_paths.values(item):
                if value.url:
                    computed = True
                elif value.exact:
                    self._file_path(value.start, rel)
                else:
                    scripts = self._scripts_named(value)
                    if scripts:
                        self.inventory.patterns.append(
                            f"{rel}: {what} '{value.start}*{value.end}' names "
                            f"{scripts} packaged script{'s' if scripts > 1 else ''}"
                        )
                    else:
                        computed = True
        if computed:
            self.inventory.unresolved.append(f"{rel}: {what} with a computed path")

    def _file_path(self, path: str, source: str) -> None:
        """Record the file a chrome.scripting path names.

        Chrome takes the text as the name of a file under the package root, so
        "%41" or "#" in it is part of the name. Where no file has that name the
        text is read as a URL, as every other reference is.
        """
        rel = self._rel(self.root / path.lstrip("/")) if path.strip("/") else None
        if rel is not None and _is_file(self.root / rel):
            self.load_file(rel, _Load(CONTENT))
        else:
            self.resolve(path, "", source, _Load(CONTENT))

    def _scripts_named(self, value: ScriptPath) -> int:
        """How many packaged files a path with an unknown part can name.

        The path has to start in a known folder and end in a script extension,
        with nothing known that climbs out ("..").

        Chrome takes the path as a file under the package root, not as a URL,
        so the ending cannot be cut off with "?" or "#". Whatever the unknown
        part holds, the file is packaged and its name ends in a script
        extension. Every such file is counted as code here. Zero leaves the
        reference unaccounted.
        """
        start = value.start[1:] if value.start.startswith("/") else value.start
        start, end = start.casefold(), value.end.casefold()
        folder = posixpath.dirname(start).split("/")
        if any(part in ("", ".", "..") for part in folder) or ".." in end.split("/"):
            return 0
        if "\\" in start + end or not end.endswith(tuple(SCRIPT_SUFFIXES)):
            return 0
        if (start, end) not in self._named and len(self._named) < _MAX_PATTERNS:
            length = len(start) + len(end)
            scripts = [
                rel for rel, name in self._package
                if len(name) >= length and name.startswith(start) and name.endswith(end)
            ]
            for script in scripts:
                self.load_file(script, _Load(CONTENT))
            self._named[start, end] = len(scripts)
        return self._named.get((start, end), 0)

    def text_code(self, path: Path) -> None:
        """Count a packaged file of any other name as code when its text could
        run as a script. Text too large to read is unaccounted. An archive, and
        a file that cannot be read, are reported by ``nested_archive``."""
        rel = self._rel(path)
        try:
            with path.open("rb") as handle:
                head = handle.read(_TEXT_SNIFF_BYTES)
        except OSError:
            return
        if archive_kind(head[:_ARCHIVE_HEAD_BYTES]) or not _is_text_start(head):
            return
        data, problem = _read_bytes(path)
        if data is None:
            # A page that cannot be read is reported where pages are read.
            if problem != "could not be read" and path.suffix.lower() not in HTML_SUFFIXES:
                self.inventory.unreadable.append(f"{rel}: text file {problem}")
            return
        if could_run_as_script(data):
            self.add_file(rel, by_text=True)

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
        self._package = [(rel, rel.casefold()) for rel in map(self._rel, package_files)]
        for path in package_files:
            suffix = path.suffix.lower()
            if suffix in CODE_SUFFIXES:
                self.add_file(self._rel(path))
            else:
                self.text_code(path)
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
        self._settle_roles()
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
