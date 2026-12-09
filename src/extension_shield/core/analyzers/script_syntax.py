"""Whether a text certainly fails to parse as a classic script.

The code inventory counts a packaged file of any name as code when its text
could run as a script. Prose, style sheets and similar text cannot: a browser
stops at the first syntax error and runs nothing. This module finds such an
error without a full parser. It reads the text token by token, the way a
script is read, and reports an error only where no reading of the text can be
valid. Wherever the reading is not certain (a "/" that could start a regular
expression or divide, a template with an embedded expression, an escape in a
name), it stops and the text counts as code.

The errors it looks for:

- a character that cannot appear outside a string, comment or template
  under any Unicode version (ASCII controls and Unicode Pattern_Syntax);
- a string or comment that is not closed;
- "#" that is neither the first line's "#!" nor the start of a private name;
- two values side by side on one line, such as two names (prose) or a number
  and a name (``0 auto``), with no operator between them;
- a name, number or string followed by "{" on the same line (a style rule),
  unless the text uses "class" or "extends" anywhere;
- "." where a value must start, such as at the start of the text (``.a{}``);
- "\\" that does not start a "\\u" escape in a name;
- "@" in a text that never uses "class" (only a class can be decorated);
- a text whose first token opens a block that starts with a string and ":"
  (an object written as text, such as JSON with comments).

A script is read as the browser reads a classic script, which is the most
lenient reading: "<!--" starts a comment, and so does "-->" at the start of
a line.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Optional, Tuple

# Words that can sit next to a value without an operator between them, or that
# change how the next token reads. Any token in this set ends a value pair.
_WORDS = frozenset(
    """
    break case catch class const continue debugger default delete do else enum
    export extends false finally for function if import in instanceof new null
    return super switch this throw true try typeof var void while with yield let
    static implements interface package private protected public await async of
    get set from as target meta accessor using source defer module
    """.split()
)

# After these a "/" starts a regular expression. None of them can be a name.
_REGEX_AFTER_WORD = frozenset(
    "return typeof instanceof in new delete void throw case do else".split()
)

_NUMBER = re.compile(
    r"(?:0[xX][0-9a-fA-F_]+|0[oO][0-7_]+|0[bB][01_]+"
    r"|(?:\d[\d_]*(?:\.[\d_]*)?|\.\d[\d_]*)(?:[eE][+-]?\d[\d_]*)?)n?"
)
_PUNCTUATORS = "{}()[];,<>+-*%&|^!~?:=.@"
_CLASS = re.compile(r"\b(?:class|extends)\b")
# Unicode Pattern_Syntax outside ASCII. Unicode guarantees this set never
# changes and never overlaps the characters a name may contain, so none of
# these can appear in a script outside a string, comment or template, under
# any Unicode version. Every other character outside ASCII is uncertain here:
# a newer Unicode version than this Python's may allow it in a name.
_PATTERN_SYNTAX = (
    (0x00A1, 0x00A7), (0x00A9, 0x00A9), (0x00AB, 0x00AC), (0x00AE, 0x00AE),
    (0x00B0, 0x00B1), (0x00B6, 0x00B6), (0x00BB, 0x00BB), (0x00BF, 0x00BF),
    (0x00D7, 0x00D7), (0x00F7, 0x00F7), (0x2010, 0x2027), (0x2030, 0x203E),
    (0x2041, 0x2053), (0x2055, 0x205E), (0x2190, 0x245F), (0x2500, 0x2775),
    (0x2794, 0x2BFF), (0x2E00, 0x2E7F), (0x3001, 0x3003), (0x3008, 0x3020),
    (0x3030, 0x3030), (0xFD3E, 0xFD3F), (0xFE45, 0xFE46),
)
_LINE_ENDS = "\n\r  "

VALUE, WORD, PUNCT, TEMPLATE = "value", "word", "punct", "template"


def _is_space(char: str) -> bool:
    return (char.isspace() or char == "﻿") and char not in _LINE_ENDS


def _starts_name(char: str) -> bool:
    return char in "$_" or char.isidentifier()


def _continues_name(char: str) -> bool:
    return char in "$_‌‍" or ("a" + char).isidentifier()


def _cannot_appear(char: str) -> bool:
    """A character that cannot appear outside a string, comment or template,
    whatever Unicode version the browser uses."""
    if char.isascii():
        return unicodedata.category(char) == "Cc"
    code = ord(char)
    return any(low <= code <= high for low, high in _PATTERN_SYNTAX)


def certainly_not_a_script(text: str) -> bool:
    """True only when ``text`` cannot parse as a classic script."""
    return _first_error(text) is not None


def _first_error(text: str) -> Optional[str]:
    i, n = 0, len(text)
    if text.startswith("#!"):
        i = _line_end(text, 0)
    # The previous token: (kind, text). None at the start of the text.
    prev: Optional[Tuple[str, str]] = None
    newline = True  # a line break since the previous token
    line_start = True  # only space and comments so far on this line
    uses_classes = _CLASS.search(text) is not None
    first = []  # the first three tokens
    while i < n:
        char = text[i]
        if char in _LINE_ENDS:
            newline = line_start = True
            i += 1
            continue
        if _is_space(char):
            i += 1
            continue
        if text.startswith("<!--", i) or (line_start and text.startswith("-->", i)):
            i = _line_end(text, i)
            continue
        if text.startswith("//", i):
            i = _line_end(text, i)
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                return "unclosed comment"
            if any(c in _LINE_ENDS for c in text[i:end]):
                # "-->" after such a comment starts a comment, as at a line start.
                newline = line_start = True
            i = end + 2
            continue
        line_start = False
        if char == "/":
            if prev is None or prev[0] == PUNCT and prev[1] not in ")]}" and prev[1] not in ("++", "--"):
                regex = True
            elif prev[0] == WORD and prev[1] in _REGEX_AFTER_WORD:
                regex = True
            elif prev[0] == VALUE or prev == (PUNCT, "]"):
                regex = False
            else:
                return None  # ")", "}", "++", a template, or a word that can be a name
            if regex:
                end = _regex_end(text, i)
                if end is None:
                    return None
                token, i = (VALUE, "/regex/"), end
            else:
                i += 1
                token = (PUNCT, "/")
        elif char in "'\"":
            end = _string_end(text, i)
            if end is None:
                return "unclosed string"
            token, i = (VALUE, "string"), end
        elif char == "`":
            end = _template_end(text, i)
            if end is None:
                return None
            # A template can follow a name (a tagged template); it is not a value here.
            token, i = (TEMPLATE, "`"), end
        elif char == "#":
            if i + 1 < n and _starts_name(text[i + 1]):
                i += 1
                continue  # a private name: the name follows
            return "stray #"
        elif char.isdigit() or (char == "." and i + 1 < n and text[i + 1].isdigit()):
            match = _NUMBER.match(text, i)
            token, i = (VALUE, "number"), match.end()
        elif _starts_name(char):
            j = i + 1
            while j < n and _continues_name(text[j]):
                j += 1
            if j < n and text[j] == "\\":
                return None if text.startswith("\\u", j) else "stray backslash"
            word = text[i:j]
            after_dot = prev is not None and prev[0] == PUNCT and prev[1] in (".", "?.")
            # A property name after "." is a name even when it is spelled as a word.
            token, i = ((WORD if word in _WORDS and not after_dot else VALUE), word), j
        elif char == "\\":
            return None if text.startswith("\\u", i) else "stray backslash"
        elif char == "@":
            if not uses_classes:
                return "@ without a class"
            token, i = (PUNCT, "@"), i + 1
        elif char in _PUNCTUATORS:
            two = text[i:i + 2]
            if text.startswith("...", i):
                token, i = (PUNCT, "..."), i + 3
            elif two == "?." and not text[i + 2:i + 3].isdigit():
                token, i = (PUNCT, two), i + 2
            elif two in ("++", "--", "=>", "**", "&&", "||", "??"):
                token, i = (PUNCT, two), i + 2
            else:
                token, i = (PUNCT, char), i + 1
            if token == (PUNCT, ".") and (
                prev is None or prev[0] == PUNCT and prev[1] not in (")", "]", "}", "++", "--")
            ):
                return "a value cannot start with ."
        elif _cannot_appear(char):
            return f"unexpected character {char!r}"
        else:
            return None
        if prev is not None and not newline and prev[0] == VALUE:
            if token[0] == VALUE:
                return "two values on one line"
            if token == (PUNCT, "{") and not uses_classes:
                return "a value before a block"
        if len(first) < 3:
            first.append(token)
            if len(first) == 3 and first[0] == (PUNCT, "{") and first[1] == (VALUE, "string") \
                    and first[2] == (PUNCT, ":"):
                return "an object where a block must start"
        prev, newline = token, False
    return None


def _line_end(text: str, i: int) -> int:
    while i < len(text) and text[i] not in _LINE_ENDS:
        i += 1
    return i


def _string_end(text: str, i: int) -> Optional[int]:
    quote, j = text[i], i + 1
    while j < len(text):
        char = text[j]
        if char == "\\":
            j += 2
            if text[j - 1:j + 1] == "\r\n":
                j += 1
            continue
        if char == quote:
            return j + 1
        if char in "\n\r":
            return None
        j += 1
    return None


def _regex_end(text: str, i: int) -> Optional[int]:
    """The end of a regular expression literal, or None when it is not certain
    to be one (it runs to the end of the line)."""
    j, in_class = i + 1, False
    while j < len(text):
        char = text[j]
        if char in _LINE_ENDS:
            return None
        if char == "\\":
            j += 2
            continue
        if char == "[":
            in_class = True
        elif char == "]":
            in_class = False
        elif char == "/" and not in_class:
            j += 1
            while j < len(text) and _continues_name(text[j]):
                j += 1
            return j
        j += 1
    return None


def _template_end(text: str, i: int) -> Optional[int]:
    """The end of a template without embedded expressions, else None."""
    j = i + 1
    while j < len(text):
        char = text[j]
        if char == "\\":
            j += 2
            continue
        if char == "`":
            return j + 1
        if text.startswith("${", j):
            return None
        j += 1
    return None
