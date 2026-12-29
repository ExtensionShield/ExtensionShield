"""The modules of a script that webpack bundled.

webpack packs many files into one script. Each file becomes a module: a function in a
table. A loader in the script runs the functions by their name in the table, or the
script hands its table over to the loader of another script. So two places in two
modules stood in two files before.

A script has modules here only when that is certain. It has none when it holds neither
webpack's loader nor its call that hands a table over, when the table holds anything
but functions, or when the script can be read in two ways.
"""

import re
from array import array
from bisect import bisect_left, bisect_right
from itertools import islice
from typing import Dict, FrozenSet, Iterable, Iterator, List, NamedTuple, Optional, Tuple

_NAME = rb"[A-Za-z_$][\w$]*+"
_STRING = rb""""(?:[^"\\\n\r]++|\\[\s\S])*+"|'(?:[^'\\\n\r]++|\\[\s\S])*+'"""
# A line comment ends at a line end, also at one of the two that are not ASCII.
_COMMENT = rb"//(?:[^\n\r\xe2]++|\xe2(?!\x80[\xa8\xa9]))*+|/\*(?:[^*]++|\*(?!/))*+\*/"
_BLANK = rb"(?:\s++|" + _COMMENT + rb")*+"

# Code and strings, up to a character that needs a closer look.
_PLAIN = re.compile(rb"(?:[^\"'`/()\[\]{}\\<-]++|" + _STRING + rb"|<(?!!--)|-(?!->))++")
_TEMPLATE = re.compile(rb"(?:[^`\\$]++|\\[\s\S]|\$(?!\{))*+(?:`|\$\{)")
_REGEX = re.compile(rb"/(?:[^/\\\[\n\r]++|\\[^\n\r]|\[(?:[^\]\\\n\r]++|\\[^\n\r])*+\])++/\w*+")
_COMMENTS = re.compile(_COMMENT)
_BLANKS = re.compile(_BLANK)
_CLOSED_BY = {b"(": b")", b"[": b"]", b"{": b"}", b"$": b"}"}
_IN_A_NAME = frozenset(
    b"$_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
) | frozenset(range(128, 256))
# After these words, and after the brackets of these, a "/" starts a regular expression.
_BEFORE_A_VALUE = frozenset(
    b"return typeof instanceof in new delete void throw case do else default extends".split()
)
_BEFORE_A_STATEMENT = frozenset(b"if while for with".split())
# After these it depends on what stands around them.
_EITHER = frozenset(b"await yield of break continue debugger".split())
# A line may end here: at a line end, or at a character that is not ASCII.
_LINE_MAY_END = re.compile(rb"[\n\r\x80-\xff]")

# What the loader does with the name of a module: it makes an object for it, and then
# runs the function that the table holds under this name.
_NO_EXPORTS_YET = re.compile(rb"\bexports\s*+:\s*+\{\s*+\}")
_LOADER = re.compile(rb"function\s++(" + _NAME + rb")\s*+\(\s*+(" + _NAME + rb")\s*+\)\s*+\{")
_MADE = re.compile(
    rb"(?<![\w$.])(" + _NAME + rb")\s*+=\s*+"
    + _NAME + rb"\s*+\[\s*+(" + _NAME + rb")\s*+\]\s*+=\s*+"
    rb"\{[^{}]*?\bexports\s*+:\s*+\{\s*+\}[^{}]*+\}"
)
_RUN = re.compile(
    rb"(?<![\w$.])(" + _NAME + rb")\s*+\[\s*+(" + _NAME + rb")\s*+\]\s*+"
    rb"(?:\.call\s*+\(\s*+(" + _NAME + rb")\.exports\s*+,|\()\s*+"
    rb"(" + _NAME + rb")\s*+,\s*+(" + _NAME + rb")\.exports\s*+,\s*+(" + _NAME + rb")\s*+\)"
)
# Real bundles stay well below these limits. They keep the time in step with the size of
# a script, and the memory small.
_LONGEST_LOADER = 3000
_MOST_LOADERS = 100
_NEARBY = 8
_MOST_BRACKETS = 1_000_000
_DEEPEST = 1000

# The loader's table: a variable in front of the loader, or the first parameter of the
# function around it.
_VARIABLE = re.compile(rb"(?:\b(?:var|let|const)\s++|,\s*+)(" + _NAME + rb")\s*+=\s*+\Z")
_FIRST_PARAMETER = re.compile(
    rb"(?:function\s*+(?:" + _NAME + rb"\s*+)?\(\s*+(" + _NAME + rb")\s*+(?:,[^()]*+)?\)"
    rb"|(?:\(\s*+(" + _NAME + rb")\s*+(?:,[^()]*+)?\)|(?<![\w$.])(" + _NAME + rb"))\s*+=>)\s*+\Z"
)
# The call that hands a table over: (self.webpackChunk = self.webpackChunk || []).push([[1], {…}])
_HANDED_OVER = re.compile(
    rb"\(\s*+(?P<list>(?:self|window|globalThis|global|this)(?:\.webpack(?:Chunk|Jsonp)[\w$]*+"
    rb"|\[\s*+(?P<quote>[\"'])webpack(?:Chunk|Jsonp)[^\"'\\\n\r]*+(?P=quote)\s*+\]))"
    rb"\s*+=\s*+(?P=list)\s*+\|\|\s*+\[\s*+\]\s*+\)\s*+\.push\s*+"
    rb"\(\s*+(?P<pushed>\[)\s*+\[[^\[\](){}]*+\]\s*+,"
)
# One function of the table, up to its body. In a table with names, the name comes first.
_PARAMETERS = rb"\(\s*+(?:" + _NAME + rb"\s*+(?:,\s*+" + _NAME + rb"\s*+){0,2})?\)"
_FUNCTION = (
    rb"(?P<wrapped>\(" + _BLANK + rb")?(?P<function>)"
    rb"(?:function\s*+(?:" + _NAME + rb"\s*+)?" + _PARAMETERS
    + rb"|(?:" + _PARAMETERS + rb"|" + _NAME + rb")\s*+=>)"
)
_BODY = _BLANK + rb"(?=\{)"
_UNNAMED = re.compile(_FUNCTION + _BODY)
_NAMED = re.compile(
    rb"(?:[\w$]++|" + _STRING + rb")\s*+"
    rb"(?::" + _BLANK + _FUNCTION + rb"|(?P<method>)" + _PARAMETERS + rb")" + _BODY
)

Range = Tuple[int, int]


class _Brackets(NamedTuple):
    """Where each bracket of a script opens and closes, in the order they open, and the
    number of the bracket around it (-1: none)."""

    opens: array
    closes: array
    around: array

    def at(self, place: int) -> Optional[int]:
        """The number of the bracket that opens at ``place``."""
        number = bisect_left(self.opens, place)
        return number if number < len(self.opens) and self.opens[number] == place else None

    def before(self, number: int) -> Iterator[int]:
        """The brackets that stand in front of one, inside the same bracket, the nearest first."""
        outer = self.around[number]
        while number - 1 > outer:
            number -= 1
            while self.around[number] != outer:
                number = self.around[number]
            yield number


def modules(script: bytes) -> List[Range]:
    """Where each module of the bundles in ``script`` starts and ends, in bytes."""
    loaders = list(_loaders(script))
    handed_over = [(call.start("pushed"), call.end()) for call in _HANDED_OVER.finditer(script)]
    if not loaders and not handed_over:
        return []
    brackets = _read(script)
    if brackets is None:
        return []
    tables = {_table_of(script, brackets, *loader) for loader in loaders}
    for pushed, place in handed_over:
        if brackets.at(pushed) is not None:  # not the text of a call, such as in a comment
            tables.add(brackets.at(_BLANKS.match(script, place).end()))
    tables.discard(None)
    return sorted({module for table in tables for module in _functions(script, brackets, table)})


def holding(places: Iterable[Range], script: bytes) -> Dict[Range, Range]:
    """Each of the ``places`` that lies in a module, with the smallest module that holds all of it."""
    found = modules(script)
    around: List[int] = []
    open_now: List[int] = []
    for number, (_, end) in enumerate(found):
        while open_now and found[open_now[-1]][1] < end:
            open_now.pop()
        around.append(open_now[-1] if open_now else -1)
        open_now.append(number)
    held = {}
    for start, end in places:
        number = bisect_right(found, (start, len(script))) - 1
        while number >= 0 and found[number][1] < end:
            number = around[number]
        if number >= 0:
            held[start, end] = found[number]
    return held


def _loaders(script: bytes) -> Iterator[Tuple[int, bytes]]:
    """Where the body of each of webpack's loaders opens, and the name of its table."""
    tried = 0
    for place in _NO_EXPORTS_YET.finditer(script):
        start = script.rfind(b"function", max(0, place.start() - _LONGEST_LOADER), place.start())
        loader = _LOADER.match(script, start) if start >= 0 else None
        if loader is None:
            continue
        tried += 1
        if tried > _MOST_LOADERS:
            return
        body = script[loader.end():loader.start() + _LONGEST_LOADER]
        made = _MADE.search(body)
        run = _RUN.search(body, made.end()) if made else None
        if run is None:
            continue
        load, name = loader.groups()
        table, *read = run.groups()
        module = made[1]
        if made[2] == name and read in ([name, m, module, module, load] for m in (None, module)):
            yield loader.end() - 1, table


def _table_of(script: bytes, brackets: _Brackets, body: int, name: bytes) -> Optional[int]:
    """The table ``name`` that a loader reads: a variable in front of the loader, or what
    the function around it is called with."""
    loader = brackets.at(body)
    if loader is None:  # the text of a loader, such as in a comment
        return None
    for table in islice(brackets.before(loader), _NEARBY):
        start = brackets.opens[table]
        variable = _VARIABLE.search(script[max(0, start - 200):start])
        if variable and variable[1] == name:
            if script[start:start + 1] == b"(":
                return brackets.at(_BLANKS.match(script, start + 1).end())
            return table
    outer = brackets.around[loader]
    if outer < 0:
        return None
    start = brackets.opens[outer]
    parameter = _FIRST_PARAMETER.search(script[max(0, start - 300):start])
    if not parameter or name not in parameter.groups():
        return None
    place = _BLANKS.match(script, brackets.closes[outer] + 1).end()
    if script[place:place + 1] == b")":
        place = _BLANKS.match(script, place + 1).end()
    if script[place:place + 1] != b"(":
        return None
    return brackets.at(_BLANKS.match(script, place + 1).end())


def _functions(script: bytes, brackets: _Brackets, table: int) -> List[Range]:
    """The functions of a table, or none when it holds anything else."""
    place = brackets.opens[table] + 1
    kind = script[place - 1:place]
    if kind not in (b"{", b"["):
        return []
    entry = _NAMED if kind == b"{" else _UNNAMED
    end, found = brackets.closes[table], []
    while True:
        place = _BLANKS.match(script, place).end()
        if place == end:
            return found
        if kind == b"[" and script[place:place + 1] == b",":  # no module has this number
            place += 1
            continue
        function = entry.match(script, place)
        body = brackets.at(function.end()) if function else None
        if body is None:
            return []
        place = brackets.closes[body] + 1
        found.append((function.start(function.lastgroup), place))
        place = _BLANKS.match(script, place).end()
        if function["wrapped"]:
            if script[place:place + 1] != b")":
                return []
            place = _BLANKS.match(script, place + 1).end()
        if place != end:
            if script[place:place + 1] != b",":
                return []
            place += 1


def _read(script: bytes) -> Optional[_Brackets]:
    """The brackets of the code in ``script``. None when it can be read in two ways, when a
    bracket, a string or a comment has no end, or when there are too many."""
    brackets = _Brackets(array("q"), array("q"), array("q"))
    # The number of each open bracket, and where the code before it ends.
    open_now: List[Tuple[int, int]] = []
    # The last comments in a row, from where the code before them ends.
    comments_start = comments_end = -1
    place, before_closed, regex_end = 0, 0, -1

    def code_end(end: int) -> int:
        """Where the code before ``end`` ends: blanks and comments are left out."""
        while end and script[end - 1] in b" \t\n\r\f\v":
            end -= 1
        return comments_start if end == comments_end else end

    def open_bracket(at: int) -> None:
        brackets.around.append(open_now[-1][0] if open_now else -1)
        open_now.append((len(brackets.opens), code_end(at)))
        brackets.opens.append(at)
        brackets.closes.append(-1)

    if script.startswith(b"#!"):
        return None
    while place < len(script):
        if len(brackets.opens) > _MOST_BRACKETS or len(open_now) > _DEEPEST:
            return None
        char = script[place:place + 1]
        in_template = False
        if char in b"([{":
            open_bracket(place)
            place += 1
        elif char in b")]}":
            if not open_now:
                return None
            closed, before_closed = open_now.pop()
            kind = script[brackets.opens[closed]:brackets.opens[closed] + 1]
            if _CLOSED_BY[kind] != char:
                return None
            brackets.closes[closed] = place
            place += 1
            in_template = kind == b"$"
        elif char == b"`":
            place += 1
            in_template = True
        elif char == b"/":
            comment = _COMMENTS.match(script, place)
            if comment:
                comments_start, comments_end = code_end(place), comment.end()
                place = comment.end()
                continue
            before = code_end(place)
            if script[before - 1:before] == b")":
                starts = _comes_after(script, before_closed, _BEFORE_A_STATEMENT)
            else:
                starts = _starts_a_regex(script, before, regex_end)
            if not starts and _LINE_MAY_END.search(script, before, place):
                return None  # it may divide, or start a statement
            if starts is None or script[place + 1:place + 2] == b"*":
                return None
            if starts:
                regex = _REGEX.match(script, place)
                if regex is None:
                    return None
                regex_end = regex.end()
            place = regex_end if starts else place + 1
        elif script.startswith(b"-->", place):  # a comment at the start of a line
            before = code_end(place)
            if not before or script[before - 1] > 127 or _LINE_MAY_END.search(script, before, place):
                return None
            place += 2
        else:
            plain = _PLAIN.match(script, place)
            if plain is None:
                return None
            place = plain.end()
        if in_template:
            text = _TEMPLATE.match(script, place)
            if text is None:
                return None
            place = text.end()
            if text[0].endswith(b"${"):
                open_bracket(place - 2)
    return None if open_now else brackets


def _comes_after(script: bytes, end: int, words: FrozenSet[bytes]) -> Optional[bool]:
    """If the code that ends at ``end`` ends with one of ``words``. None when not certain."""
    start = end
    while start and end - start < 12 and script[start - 1] in _IN_A_NAME:
        if script[start - 1] > 127:  # a letter, or a blank that is not ASCII
            return None
        start -= 1
    if script[start - 1:start] in (b".", b"#"):  # the name of a property, or "..." and a word
        return None if script[start - 2:start] == b".." else False
    word = script[start:end]
    return None if word in _EITHER else word in words


def _starts_a_regex(script: bytes, end: int, regex_end: int) -> Optional[bool]:
    """If a "/" after the code that ends at ``end`` starts a regular expression, or divides.
    None when this depends on more than the last word or character."""
    counted = end
    while script[end - 2:end] in (b"++", b"--"):  # what stands in front of them decides
        end -= 2
    last = script[max(0, end - 1):end]
    if last in b"(,=:[!&|?{;+-*%<>~^":  # also at the start of the script
        return True
    if last == b"/":
        return end != regex_end if end == counted else None  # a comment may stand there
    if last == b"." and script[end - 3:end] == b"...":
        return True
    if last in b"]\"'`":
        return False
    if script[end - 1] not in _IN_A_NAME:
        return None
    return _comes_after(script, end, _BEFORE_A_VALUE)
