"""A call in a script to an address on another host, read as text.

The address is in the call or in a variable, and its text is read as a browser reads
it. A call to the computer itself is left out. The reading takes time in step with the
length of the script.
"""

import ipaddress
import re
import sys
import unicodedata
from collections import Counter
from typing import Dict, Optional, Set, Tuple, Union
from urllib.parse import unquote

# The finding for such a call, written like a rule of the rule files. Its text is
# the same for every call and holds nothing of it: the gates read a finding's words.
RULE = {
    "id": "banking.third_party.external_address",
    "severity": "WARNING",
    "message": "The code calls an address on another host.",
    "metadata": {"category": "third-party-api"},
}

_NAME = r"(?!\d)[\w$]+"
# A call that makes a request, up to its address.
_CALL = re.compile(
    r"(?:[fF]etch|sendBeacon)\s*(?:\?\.\s*)?\(\s*(?:new\s+(?:URL|Request)\s*\(\s*)?"
    r"|\.open\s*\((?:[^(),;]|\(\)){1,80},\s*"
)
# A value in a template, and the character that stands for it.
_VALUE = r"\$\{(?:[^{}]++|\{[^{}]*+\})*+\}"
_UNKNOWN = "\ufffc"
# Text in quotes that can begin with an address. Without ``end``, more can follow it.
_TEXT = re.compile(
    r"""(?P<quote>(?P<template>`)|["'])(?=[\0-\x20]*[\\/hH])"""
    r"""(?P<raw>(?:[^\\"'`$]++|\\[\s\S]|(?!(?P=quote))["'`]"""
    rf"""|(?(template)(?:{_VALUE}|\$(?!\{{))|\$))*+)"""
    r"""(?P<end>(?P=quote)(?!\s*[+.\[]))?"""
)
# A character written as a code or after a backslash, or a value in a template.
_CODED = re.compile(
    r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]+)\}|([0-3]?[0-7]{1,2})"
    rf"|(\r\n|[\s\S]))|{_VALUE}"
)
_AFTER_BACKSLASH = {
    **dict(zip("bfnrtv", "\b\f\n\r\t\v")),
    **dict.fromkeys(("\n", "\r", "\r\n", "\u2028", "\u2029"), ""),
}
# What a browser drops: blanks around an address, and tabs and line ends anywhere in it.
_BLANKS = "".join(map(chr, range(33)))
_DROPPED = dict.fromkeys(map(ord, "\t\n\r"))
# An address up to the end of its host. All before the last @ is a user's name.
_ADDRESS = re.compile(
    r"(?:https?:[/\\]*|[/\\]{2,})(?:[^/\\?#]*@)?"
    rf"(\[[^/\\?#\]]*\]|[^/\\?#:{_UNKNOWN}]*)",
    re.IGNORECASE,
)
# A host with a dot in its name.
_HOST_NAME = re.compile(r"[^\0-\x20#%/:<>?@\[\\\]^|]+\.[^\W\d_][\w-]+")
# An IPv4 address: one to four numbers, each decimal, octal or hexadecimal.
_NUMBERS = re.compile(r"(?:0x[0-9a-f]*|[0-9]+)(?:\.(?:0x[0-9a-f]*|[0-9]+)){0,3}")
# A variable as the address, or as its beginning.
_VARIABLE = re.compile(rf"(?:`\$\{{\s*)?({_NAME})\s*[,)+}}]")
# A value given to a name.
_GIVEN = re.compile(rf"(?<![\w$.])({_NAME})\s*(?:\|\||&&|\?\?)?=(?!=)\s*")
# Names that get a value in another way: as parameters, from an object or an array
# taken apart, or in a loop. The first line passes over conditions.
_BOUND = re.compile(
    r"\b(?:if|while|switch)\s*\([^()]*\)\s*\{"
    r"|\bfunction\b[\s\w$*]{0,100}\(([^()]*)"
    r"|\(([^()]*)\)\s*(?:=>|\{)"
    r"|\{([^{}]*)\}\s*(?:=(?!=)|(?:of|from)\b)"
    r"|(?<![\w$)\]])\[([^\[\]]*)\]\s*(?:=(?!=)|of\b)"
    rf"|\b(?:const|let|var)\s+({_NAME})\s+(?:of|in)\b"
)


def finding(path: str, name: str) -> Optional[Dict]:
    """The finding for the script at ``path``, reported as ``name``, or None without such a call."""
    try:
        with open(path, encoding="utf-8", errors="ignore") as handle:
            text = handle.read()
    except OSError:  # the coverage record names a script that cannot be read
        return None
    place = first_call(text)
    if place is None:
        return None
    start, end = (
        {"line": text.count("\n", 0, at) + 1, "col": at - text.rfind("\n", 0, at), "offset": at}
        for at in place
    )
    return {
        "check_id": RULE["id"],
        "path": name,
        "start": start,
        "end": end,
        "offset_unit": "character",
        "extra": {
            "severity": RULE["severity"],
            "message": RULE["message"],
            "metadata": dict(RULE["metadata"]),
            "lines": "",
        },
    }


def first_call(text: str) -> Optional[Tuple[int, int]]:
    """Where the first such call in ``text`` starts, and where its address was read to."""
    names = None
    for call in _CALL.finditer(text):
        address = _on_another_host(text, call.end())
        if address is None:
            address = _VARIABLE.match(text, call.end())
            if address is None:
                continue
            if names is None:
                names = _names_of_addresses(text)
            if address.group(1) not in names:
                continue
        return call.start(), address.end()
    return None


def _on_another_host(text: str, at: int) -> Optional[re.Match]:
    """The text at this place, if it is an address whose host is not the computer itself."""
    found = _TEXT.match(text, at)
    if found is None:
        return None
    value = _CODED.sub(_character, found["raw"]).translate(_DROPPED).strip(_BLANKS)
    address = _ADDRESS.match(value)
    if address is None:
        return None
    host, after = _plain(address[1]), address.end()
    more = value.startswith(_UNKNOWN, after) or (after == len(value) and found["end"] is None)
    if more and host.endswith("."):
        return None
    host = host.removesuffix(".")
    number = _ip_address(host)
    if number is not None:
        itself = number.is_loopback or number.is_unspecified
    elif _HOST_NAME.fullmatch(host):
        itself = host.endswith(".localhost")
    else:
        return None
    return found if more or not itself else None


def _character(coded: re.Match) -> str:
    """The character that ``coded`` stands for."""
    by_hex, by_octal, other = coded[1] or coded[2] or coded[3], coded[4], coded[5]
    if by_hex or by_octal:
        return chr(min(int(by_hex or by_octal, 16 if by_hex else 8), sys.maxunicode))
    return _UNKNOWN if other is None else _AFTER_BACKSLASH.get(other, other)


def _plain(host: str) -> str:
    """The host in small letters, with its percent codes and its wide characters read."""
    if "%" in host or not host.isascii():
        host = unicodedata.normalize("NFKC", unquote(host)).replace("\u3002", ".")
        host = "".join(char for char in host if unicodedata.category(char) != "Cf")
    return host.lower()


def _ip_address(host: str) -> Union[ipaddress.IPv4Address, ipaddress.IPv6Address, None]:
    """The IP address a browser reads ``host`` as; the last number fills the rest of it."""
    try:
        if host.startswith("["):
            address = ipaddress.IPv6Address(host[1:-1])
            return address.ipv4_mapped or address
        if not _NUMBERS.fullmatch(host):
            return None
        *first, last = map(_number, host.split("."))
        if max(first, default=0) > 255 or last >= 256 ** (4 - len(first)):
            return None
        for place, number in enumerate(first):
            last += number * 256 ** (3 - place)
        return ipaddress.IPv4Address(last)
    except ValueError:
        return None


def _number(part: str) -> int:
    if part.startswith("0x"):
        return int(part[2:] or "0", 16)
    return int(part, 8 if part.startswith("0") else 10)


def _names_of_addresses(text: str) -> Set[str]:
    """The names that get a value once in ``text``, and it is an address on another host."""
    given = [(value.group(1), value.end()) for value in _GIVEN.finditer(text)]
    names = {name for name, at in given if _on_another_host(text, at)}
    if not names:
        return names
    times = Counter(name for name, _ in given)
    for bound in _BOUND.finditer(text):
        if bound.lastindex:
            times.update(re.findall(_NAME, bound.group(bound.lastindex)))
    return {name for name in names if times[name] == 1}
