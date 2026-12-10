"""Read the path a script loader is given, from the source text of the call.

The code inventory has to know which packaged file ``importScripts(...)``,
``import(...)``, ``new Worker(...)`` or a ``chrome.scripting`` file list names.
Nothing is run. A value is read only where the text itself fixes it:

- string and template literals, joined with ``+``;
- ``cond ? a : b``, which can be either value;
- ``chrome.runtime.getURL(x)`` and ``new URL(x, import.meta.url)`` around those.

Any other part (a variable, a call, another operator) is unknown. A value with
an unknown part keeps the text before and after it, so ``"lang/" + code + ".js"``
reads as "starts with ``lang/``, ends with ``.js``". Text the reader cannot
follow is unknown as a whole. It never guesses.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

_MAX_DEPTH = 40
_MAX_SPAN = 50_000
_MAX_VALUES = 8
# A path is a short expression. Nothing longer than this is read as one.
_MAX_TOKENS = 1_000


@dataclass(frozen=True)
class ScriptPath:
    """One value a script reference can take.

    ``end`` is None when the whole value is known, and ``start`` holds it.
    Otherwise the value begins with ``start``, ends with ``end``, and what lies
    between is unknown. ``url`` marks a full URL (``runtime.getURL``,
    ``new URL``): text put in front of one does not make a longer path.
    ``parsed`` marks one that ``new URL`` made. It rewrites the path ("a/." is
    "a/"), so text joined on after it does not continue the text read here.
    """

    start: str
    end: Optional[str] = None
    url: bool = False
    parsed: bool = False

    @property
    def exact(self) -> bool:
        return self.end is None


UNKNOWN = ScriptPath("", "")


class _Unreadable(Exception):
    """The text cannot be followed, so nothing is read from it."""


class Allowance:
    """How much text the calls in one file may still take to read.

    A call is read in one pass of at most ``_MAX_SPAN`` characters. Without a
    limit on their sum, a file with an unclosed call on every line is read
    once per line. With it, the calls in a file take time in proportion to its
    length to read. A call there is no allowance left for is not read.
    """

    def __init__(self, size: int):
        self.left = size + 4 * _MAX_SPAN


@dataclass(frozen=True)
class _Token:
    # "str": the text of a string literal. "tpl": the parts of a template literal.
    # "group": (opening bracket, tokens inside). "word": names, dots and digits.
    # "op": one other character. "other": a literal this reader does not use.
    kind: str
    value: object = None

    def is_op(self, char: str) -> bool:
        return self.kind == "op" and self.value == char


Tokens = Sequence[_Token]

_SPACE = re.compile(r"\s+")
_COMMENT = re.compile(r"//[^\n\r\u2028\u2029]*|/\*.*?\*/", re.S)
_QUOTED = re.compile(
    r"""'((?:\\(?:\r\n|[\s\S])|[^'\\\n\r])*)'|"((?:\\(?:\r\n|[\s\S])|[^"\\\n\r])*)\""""
)
_TEMPLATE_TEXT = re.compile(r"[^`\\$]+")
_WORD = re.compile(r"[\w$.]+")
_REGEX = re.compile(r"/(?:\\.|\[(?:\\.|[^\]\\\n\r])*\]|[^/\\\[\n\r])+/[A-Za-z]*")
_CLOSING = {"(": ")", "[": "]", "{": "}"}
# A value comes after these words: a "/" there opens a regular expression
# instead of dividing, and a "+" is a sign.
_BEFORE_A_VALUE = frozenset({
    "return", "typeof", "case", "do", "else", "in", "of", "void", "delete",
    "throw", "new", "instanceof", "yield", "await", "extends",
})
# These can also be the name of a variable, and a "/" after a name divides.
_ALSO_NAMES = frozenset({"of", "yield", "await"})

_ESCAPE = re.compile(r"\\(?:u\{([0-9a-fA-F]+)\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|(\r\n|[\s\S]))")
_ESCAPED = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
_LINE_ENDS = ("\n", "\r\n", "\r", "\u2028", "\u2029")
_LINE_BREAKS = "\n\r\u2028\u2029"


def _decode(raw: str) -> Optional[str]:
    """The text a string literal stands for, or None when an escape is not understood."""
    if "\\" not in raw:
        return raw
    out, pos = [], 0
    for match in _ESCAPE.finditer(raw):
        out.append(raw[pos:match.start()])
        pos = match.end()
        code = match.group(1) or match.group(2) or match.group(3)
        if code:
            point = int(code, 16)
            if point > 0x10FFFF or 0xD800 <= point <= 0xDFFF:
                return None
            out.append(chr(point))
            continue
        char = match.group(4)
        if char in _LINE_ENDS:
            continue
        # A broken \u or \x, or an octal escape.
        if char in "ux" or char in "123456789" or (char == "0" and raw[pos:pos + 1].isdigit()):
            return None
        out.append(_ESCAPED.get(char, char))
    out.append(raw[pos:])
    return "".join(out)


def _divides(before: List[_Token]) -> bool:
    """Whether a "/" after these tokens divides. False means it opens a regular expression."""
    if not before:
        return False
    last = before[-1]
    if last.kind == "word":
        if last.value not in _BEFORE_A_VALUE:
            return True
        # After a name it divides, and any of these words is a name after a
        # dot ("a. in / 2"). The text does not say which it is.
        after_dot = before[-2:-1] and before[-2].kind == "word" and before[-2].value.endswith(".")
        if last.value in _ALSO_NAMES or after_dot:
            raise _Unreadable
        return False
    if last.kind == "op":
        # After "++" or "--" it can be either.
        if last.value in "+-" and before[-2:-1] == [last]:
            raise _Unreadable
        return False
    if last.kind == "group" and last.value[0] != "[":
        # After ")" or "}" it can be either.
        raise _Unreadable
    return True


def _opens_its_line(text: str, pos: int) -> bool:
    """Whether only space, or a comment, lies between the start of the line and ``pos``."""
    index = pos - 1
    while index >= 0 and text[index] not in _LINE_BREAKS and (
        text[index].isspace() or text[index] == "\ufeff"
    ):
        index -= 1
    return index < 0 or text[index] in _LINE_BREAKS or text.startswith("*/", index - 1)


def _tokens(
    text: str, pos: int, depth: int = 0, stop: str = "", limit: Optional[int] = None
) -> Tuple[List[_Token], int]:
    """Tokens from ``pos`` up to the first unmatched closing bracket or the end of the text.

    A character in ``stop`` ends them too, when it is outside every bracket.
    Nothing past ``limit`` is read: ``_MAX_SPAN`` characters on, unless given.
    """
    if depth > _MAX_DEPTH:
        raise _Unreadable
    tokens: List[_Token] = []
    if limit is None:
        limit = min(len(text), pos + _MAX_SPAN)
    while pos < limit:
        char = text[pos]
        space = _SPACE.match(text, pos, limit)
        if space:
            pos = space.end()
        elif char in stop:
            return tokens, pos
        elif char in "'\"":
            match = _QUOTED.match(text, pos, limit)
            if not match:
                raise _Unreadable
            decoded = _decode(match.group(1) if match.group(1) is not None else match.group(2))
            tokens.append(_Token("other") if decoded is None else _Token("str", decoded))
            pos = match.end()
        elif char == "`":
            parts, pos = _template(text, pos + 1, depth, limit)
            tokens.append(_Token("tpl", parts))
        elif char in _CLOSING:
            inside, end = _tokens(text, pos + 1, depth + 1, limit=limit)
            if text[end:end + 1] != _CLOSING[char]:
                raise _Unreadable
            tokens.append(_Token("group", (char, inside)))
            pos = end + 1
        elif char in ")]}":
            return tokens, pos
        elif char == "/":
            comment = _COMMENT.match(text, pos, limit)
            if comment:
                pos = comment.end()
            elif text.startswith("/*", pos):
                raise _Unreadable
            elif _divides(tokens):
                tokens.append(_Token("op", char))
                pos += 1
            else:
                match = _REGEX.match(text, pos, limit)
                if not match:
                    raise _Unreadable
                tokens.append(_Token("other"))
                pos = match.end()
        elif text.startswith("<!--", pos) or (
            text.startswith("-->", pos) and _opens_its_line(text, pos)
        ):
            # In a classic script these start a comment that runs to the end of
            # the line. In a module they are operators. The text does not say which.
            raise _Unreadable
        else:
            match = _WORD.match(text, pos, limit)
            if match:
                tokens.append(_Token("word", match.group()))
                pos = match.end()
            else:
                tokens.append(_Token("op", char))
                pos += 1
    if pos < len(text):
        raise _Unreadable
    return tokens, pos


def _template(text: str, pos: int, depth: int, limit: int) -> Tuple[list, int]:
    """Parts of the template literal whose opening backtick is just before ``pos``.

    A part is its literal text (a str) or the tokens of a ``${...}`` expression.
    """
    parts: list = []
    start = pos
    while pos < limit:
        plain = _TEMPLATE_TEXT.match(text, pos, limit)
        if plain:
            pos = plain.end()
            continue
        char = text[pos]
        if char == "\\":
            pos += 2
        elif char == "`":
            parts.append(text[start:pos])
            return parts, pos + 1
        elif text.startswith("${", pos):
            parts.append(text[start:pos])
            inside, end = _tokens(text, pos + 2, depth + 1, limit=limit)
            if text[end:end + 1] != "}":
                raise _Unreadable
            parts.append(inside)
            pos = start = end + 1
        else:
            pos += 1
    raise _Unreadable


def _split(tokens: Tokens, char: str) -> List[Tokens]:
    pieces: List[Tokens] = []
    start = 0
    for index, token in enumerate(tokens):
        if token.is_op(char):
            pieces.append(tokens[start:index])
            start = index + 1
    pieces.append(tokens[start:])
    return pieces


# -- values ---------------------------------------------------------------------

_GET_URL = frozenset(
    f"{scope}{api}.{part}.getURL"
    for scope in ("", "globalThis.", "self.", "window.")
    for api in ("chrome", "browser")
    for part in ("runtime", "extension")
)
_URL = frozenset({"URL", "globalThis.URL", "self.URL", "window.URL"})
# The address of the module that is running: its own file in the package.
# "location" is not read. In a content script it is the address of the web page.
_OWN_URL = _Token("word", "import.meta.url")
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
# What a browser does to a URL before it reads it: it drops the control
# characters and spaces around it and the tabs and line breaks in it, and it
# takes a backslash for "/".
_URL_EDGES = "".join(map(chr, range(0x21)))
_URL_REWRITES = {**dict.fromkeys(map(ord, "\t\n\r")), ord("\\"): "/"}


def url_input(text: str) -> str:
    """``text`` as a browser starts to read it as a URL."""
    return text.strip(_URL_EDGES).translate(_URL_REWRITES)


def _join(left: ScriptPath, right: ScriptPath) -> ScriptPath:
    """``left + right``."""
    if right.url:
        return right if left.exact and not left.start else UNKNOWN
    if left.parsed:
        return left if right.exact and not right.start else UNKNOWN
    if left.exact:
        return ScriptPath(left.start + right.start, right.end, left.url)
    return ScriptPath(left.start, left.end + right.start if right.exact else right.end, left.url)


def _joined(pieces: Sequence[List[ScriptPath]]) -> List[ScriptPath]:
    joined = [ScriptPath("")]
    for piece in pieces:
        joined = [_join(left, right) for left in joined for right in piece]
        if len(joined) > _MAX_VALUES:
            return [UNKNOWN]
    return joined


def _from_package_root(value: ScriptPath) -> ScriptPath:
    """``runtime.getURL(value)``: the same path, taken from the package root."""
    if value.url:
        return UNKNOWN
    start = value.start if value.start.startswith("/") else "/" + value.start
    return ScriptPath(start, value.end, url=True)


def _beside_the_module(value: ScriptPath) -> ScriptPath:
    """``new URL(value, import.meta.url)``: a path beside the running module.

    Only a value known in full is read. An unknown part can turn the rest into
    anything: a scheme in front, ".." to climb, "?" to cut the end off.
    """
    start = url_input(value.start)
    if not value.exact or not start or start[0] in "?#":
        return UNKNOWN
    if not (value.url or _SCHEME.match(start) or start.startswith(("/", "./", "../"))):
        start = "./" + start
    return ScriptPath(start, url=True, parsed=True)


def _new_url(tokens: Tokens) -> List[ScriptPath]:
    """``new URL(path, base)``, with ``.href`` or ``.toString()`` after it or not."""
    if len(tokens) < 2 or tokens[0].kind != "word" or tokens[0].value not in _URL:
        return [UNKNOWN]
    call, rest = tokens[1], tokens[2:]
    if call.kind != "group" or call.value[0] != "(":
        return [UNKNOWN]
    as_text = not rest or list(rest) in (
        [_Token("word", ".href")],
        [_Token("word", ".toString"), _Token("group", ("(", []))],
    )
    arguments = _split(call.value[1], ",")
    if not as_text or len(arguments) > 2:
        return [UNKNOWN]
    if len(arguments) == 2 and list(arguments[1]) == [_OWN_URL]:
        return [_beside_the_module(value) for value in _values(arguments[0])]
    # Any other base, or none: only a value that is already a full URL is known.
    return [
        ScriptPath(url_input(value.start), url=True, parsed=True)
        if value.url and value.exact else UNKNOWN
        for value in _values(arguments[0])
    ]


def _part(tokens: Tokens) -> List[ScriptPath]:
    """One operand of ``+``."""
    if not tokens:
        return [UNKNOWN]
    first = tokens[0]
    if len(tokens) == 1:
        if first.kind == "str":
            return [ScriptPath(first.value)]
        if first.kind == "tpl":
            pieces = []
            for part in first.value:
                if isinstance(part, str):
                    # A line break in a template is "\n" however the file spells it.
                    text = _decode(part.replace("\r\n", "\n").replace("\r", "\n"))
                    pieces.append([UNKNOWN if text is None else ScriptPath(text)])
                else:
                    pieces.append(_values(part))
            return _joined(pieces)
        if first.kind == "group" and first.value[0] == "(":
            return _values(first.value[1])
        return [UNKNOWN]
    if first.kind != "word":
        return [UNKNOWN]
    if first.value == "new":
        return _new_url(tokens[1:])
    call = tokens[1]
    is_call = len(tokens) == 2 and call.kind == "group" and call.value[0] == "("
    if is_call and first.value in _GET_URL:
        arguments = _split(call.value[1], ",")
        if len(arguments) == 1:
            return [_from_package_root(value) for value in _values(arguments[0])]
    return [UNKNOWN]


_IN, _INSTANCEOF, _YIELD = (_Token("word", word) for word in ("in", "instanceof", "yield"))


def _only_chooses(condition: Tokens) -> bool:
    """Whether the text before "?" only picks one of the two values.

    "x => c ? a : b" is a function, and "x += c ? a : b" adds to x. A plain
    "x = c ? a : b" still has the value a or b, and "==", "!=", "<=" and ">="
    compare.
    """
    for index, token in enumerate(condition):
        if not token.is_op("="):
            continue
        before = condition[index - 1] if index else _Token("other")
        after = condition[index + 1] if index + 1 < len(condition) else _Token("other")
        if after.is_op(">"):
            return False
        if after.is_op("=") or before.kind != "op" or before.value in "=!":
            continue
        # "<=" and ">=" compare. "<<=" and ">>=" assign.
        if before.value in "<>" and condition[index - 2:index - 1] != [before]:
            continue
        return False
    return True


def _values(tokens: Tokens) -> List[ScriptPath]:
    if _YIELD in tokens:
        # "yield x" has the value the caller sends back, not x.
        return [UNKNOWN]
    if tokens and tokens[0].kind == "word" and tokens[0].value.startswith("..."):
        # "...x" spreads x: every character of a string is an argument of its own.
        return [UNKNOWN]
    found: List[ScriptPath] = []
    while True:
        question = next((i for i, token in enumerate(tokens) if token.is_op("?")), None)
        if question is None:
            break
        # cond ? a : b
        nested, colon = 0, None
        for index in range(question + 1, len(tokens)):
            if tokens[index].is_op("?"):
                nested += 1
                if nested > _MAX_VALUES:
                    # Each one nested in another adds a value.
                    return [UNKNOWN]
            elif tokens[index].is_op(":"):
                if not nested:
                    colon = index
                    break
                nested -= 1
        if colon is None or not _only_chooses(tokens[:question]):
            return [UNKNOWN]
        found += _values(tokens[question + 1:colon])
        if len(found) > _MAX_VALUES:
            return [UNKNOWN]
        tokens = tokens[colon + 1:]
    for index, token in enumerate(tokens):
        # Any other operator binds looser than "+", or changes the value.
        if (token.kind == "op" and token.value != "+") or token in (_IN, _INSTANCEOF):
            return [UNKNOWN]
        # A "+" with no value before it makes a number of what follows, and
        # "++" counts. Neither leaves the text as it is written.
        before = tokens[index - 1] if index else token
        if token.is_op("+") and (
            before.kind == "op" or (before.kind == "word" and before.value in _BEFORE_A_VALUE)
        ):
            return [UNKNOWN]
    found += _joined([_part(piece) for piece in _split(tokens, "+")])
    return found if len(found) <= _MAX_VALUES else [UNKNOWN]


def _size(tokens: Tokens) -> int:
    """How many tokens there are, with those inside brackets and templates."""
    size = len(tokens)
    for token in tokens:
        if token.kind == "group":
            size += _size(token.value[1])
        elif token.kind == "tpl":
            size += sum(_size(part) for part in token.value if not isinstance(part, str))
    return size


def values(tokens: Tokens) -> List[ScriptPath]:
    """Every value the expression can take. What cannot be read is UNKNOWN."""
    try:
        return _values(tokens) if _size(tokens) <= _MAX_TOKENS else [UNKNOWN]
    except RecursionError:
        return [UNKNOWN]


# -- where a value sits in the source ---------------------------------------------

def _read(
    text: str, pos: int, allowance: Optional[Allowance], stop: str = ""
) -> Tuple[Optional[List[_Token]], int]:
    """Tokens from ``pos`` and where they end. The tokens are None when they cannot be followed.

    What is read comes off the allowance: the text up to the end, or the whole
    span the reader was given when it could not follow it.
    """
    span = _MAX_SPAN if allowance is None else max(0, min(_MAX_SPAN, allowance.left))
    limit = min(len(text), pos + span)
    try:
        tokens, end = _tokens(text, pos, stop=stop, limit=limit)
    except (_Unreadable, RecursionError):
        tokens, end = None, limit
    if allowance is not None:
        allowance.left -= end - pos
    return tokens, end


def call_arguments(
    text: str, opening: int, allowance: Optional[Allowance] = None
) -> Optional[Tuple[List[Tokens], int]]:
    """Arguments of the call whose "(" is at ``opening``, and the index of its ")".

    None when the call cannot be followed to its end.
    """
    tokens, end = _read(text, opening + 1, allowance)
    if tokens is None or text[end:end + 1] != ")":
        return None
    return (_split(tokens, ",") if tokens else []), end


# No expression begins with one of these. Text such as "import(...)" in a message
# or "import(?: all)" in a pattern does.
_NEVER_FIRST = "?:=*%&|^<>;"


def starts_an_expression(argument: Tokens) -> bool:
    """False when the argument is text that cannot be code."""
    if not argument:
        return False
    first = argument[0]
    if first.kind == "word" and first.value.startswith("..."):
        # "...list" spreads a list into the call. "..." alone is an ellipsis.
        return len(first.value) > 3 or len(argument) > 1
    if first.kind == "word" and first.value.startswith("."):
        return first.value[1:2].isdigit()
    return not (first.kind == "op" and first.value in _NEVER_FIRST)


def property_value(
    text: str, start: int, allowance: Optional[Allowance] = None
) -> Optional[Tokens]:
    """The expression at ``start``, up to the "," or bracket that ends the property.

    None when it cannot be followed.
    """
    return _read(text, start, allowance, stop=",;")[0]


_FILE_KEY = (_Token("word", "file"), _Token("str", "file"))


def list_items(value: Tokens) -> Optional[List[Tokens]]:
    """Items of a ``[...]`` file list. ``{file: x}`` counts as ``x``. None when it is not a list."""
    if len(value) != 1 or value[0].kind != "group" or value[0].value[0] != "[":
        return None
    items = []
    for item in _split(value[0].value[1], ","):
        if len(item) == 1 and item[0].kind == "group" and item[0].value[0] == "{":
            inside = item[0].value[1]
            if inside and inside[-1].is_op(","):
                inside = inside[:-1]
            named_file = len(inside) > 2 and inside[0] in _FILE_KEY and inside[1].is_op(":")
            only_file = named_file and not any(token.is_op(",") for token in inside)
            item = inside[2:] if only_file else [_Token("other")]
        if item:
            items.append(item)
    return items
