"""Reading the path a script loader is given, from the text of the call."""

import pytest

from extension_shield.core.analyzers import script_paths
from extension_shield.core.analyzers.script_paths import UNKNOWN, ScriptPath


def _read(expression):
    """Values of the one argument in ``f(<expression>)``."""
    arguments, _ = script_paths.call_arguments(f"f({expression})", 1)
    assert len(arguments) == 1
    return script_paths.values(arguments[0])


@pytest.mark.parametrize(
    "expression",
    [
        "'lib/a.js'",
        '"lib/" + "a.js"',
        "`lib/a.js`",
        "`lib/${'a'}.js`",
        "('lib/' + ('a' + '.js'))",
        r"'lib\x2fa.js'",
        r"'lib\u{2f}a.js'",
        "'lib/a\\\n.js'",
        "/* webpackChunkName: 'a' */ 'lib/a.js'",
        "'lib/a.js' // the helper\n",
    ],
)
def test_a_value_written_out_in_the_text_is_read_in_full(expression):
    assert _read(expression) == [ScriptPath("lib/a.js")]


def test_a_conditional_can_be_either_value():
    assert _read("dev ? 'a.js' : 'b.js'") == [ScriptPath("a.js"), ScriptPath("b.js")]
    assert _read("'lib/' + (min ? 'a.min' : 'a') + '.js'") == [
        ScriptPath("lib/a.min.js"), ScriptPath("lib/a.js"),
    ]
    assert _read("x ? 'a.js' : y ? 'b.js' : 'c.js'") == [
        ScriptPath("a.js"), ScriptPath("b.js"), ScriptPath("c.js"),
    ]
    assert _read("x ? y ? 'a.js' : 'b.js' : 'c.js'") == [
        ScriptPath("a.js"), ScriptPath("b.js"), ScriptPath("c.js"),
    ]
    assert _read("'a' in table ? 'a.js' : 'b.js'") == [ScriptPath("a.js"), ScriptPath("b.js")]


def test_more_values_than_the_reader_keeps_are_unknown():
    choices = " : ".join(f"c{n} ? 'a{n}.js'" for n in range(script_paths._MAX_VALUES)) + " : 'z.js'"
    assert _read(choices) == [UNKNOWN]


def test_conditionals_nested_deeper_than_the_values_kept_are_unknown():
    """Each one nested in another adds a value, so the rest is not followed."""
    depth = script_paths._MAX_VALUES + 2
    assert _read("c ? " * depth + "'a.js'" + " : 'b.js'" * depth) == [UNKNOWN]


def test_a_long_expression_is_not_read():
    """A path is a short expression."""
    assert _read(" + ".join(["'a'"] * 40)) == [ScriptPath("a" * 40)]
    pieces = " + ".join(["'a'"] * (script_paths._MAX_TOKENS // 2 + 1))
    assert _read(pieces) == [UNKNOWN]
    assert _read("(" * 30 + pieces + ")" * 30) == [UNKNOWN]
    assert _read("`${" + pieces + "}`") == [UNKNOWN]


def test_a_conditional_too_deep_to_follow_is_unknown():
    assert _read("c ? " * 3000 + "'a.js'" + " : 'b.js'" * 3000) == [UNKNOWN]


@pytest.mark.parametrize(
    "expression, value",
    [
        ("chrome.runtime.getURL('lib/a.js')", "/lib/a.js"),
        ("browser.runtime.getURL('/lib/a.js')", "/lib/a.js"),
        ("chrome.extension.getURL('lib/' + 'a.js')", "/lib/a.js"),
        ("self.chrome.runtime.getURL('lib/') + 'a.js'", "/lib/a.js"),
    ],
)
def test_a_path_under_the_package_address_is_read(expression, value):
    assert _read(expression) == [ScriptPath(value, url=True)]


@pytest.mark.parametrize(
    "expression, value",
    [
        ("new URL('a.js', import.meta.url)", "./a.js"),
        ("new URL('./a.js', import.meta.url).href", "./a.js"),
        ("new URL('../a.js', import.meta.url).toString()", "../a.js"),
        ("new URL('/a.js', import.meta.url)", "/a.js"),
        ("new URL('' + new URL('a.js', import.meta.url).href, import.meta.url)", "./a.js"),
        ("new URL(chrome.runtime.getURL('a.js'))", "/a.js"),
        ("new URL('https://cdn.example.test/a.js', import.meta.url)", "https://cdn.example.test/a.js"),
        # A backslash in it is "/".
        (r"new URL('\\a.js', import.meta.url)", "/a.js"),
        (r"new URL('lib\\a.js', import.meta.url)", "./lib/a.js"),
        (r"new URL(chrome.runtime.getURL('lib\\a.js'))", "/lib/a.js"),
        # A URL drops the spaces around it and the line breaks in it.
        (r"new URL(' a\n.js ', import.meta.url)", "./a.js"),
        ("'' + new URL('a.js', import.meta.url) + ''", "./a.js"),
    ],
)
def test_a_url_made_from_a_written_path_is_read(expression, value):
    assert _read(expression) == [ScriptPath(value, url=True, parsed=True)]


def test_text_joined_on_after_new_url_is_not_read():
    """new URL rewrites the path: 'lib/.' becomes 'lib/', and the text after lands there."""
    assert _read("new URL('lib/.', import.meta.url) + 'a.js'") == [UNKNOWN]
    assert _read("new URL('lib/', import.meta.url) + 'a.js'") == [UNKNOWN]
    assert _read("`${new URL('lib/', import.meta.url)}a.js`") == [UNKNOWN]


@pytest.mark.parametrize(
    "expression, start, end",
    [
        ("'lang/' + code + '.js'", "lang/", ".js"),
        ("`lang/${code}.js`", "lang/", ".js"),
        ("'lang/' + a + '/' + b + '.js'", "lang/", ".js"),
        ("'lang/' + (a || b) + '.js'", "lang/", ".js"),
        ("'lang/' + names[i] + '.js'", "lang/", ".js"),
        ("'lang/' + pick(code) + '.js'", "lang/", ".js"),
        ("'lang/' + code", "lang/", ""),
        ("code + '.js'", "", ".js"),
    ],
)
def test_an_unknown_part_leaves_the_start_and_the_end(expression, start, end):
    assert _read(expression) == [ScriptPath(start, end)]


def test_a_url_with_an_unknown_part_keeps_its_text_only_where_text_is_joined():
    """getURL puts the package address in front of the text. new URL rewrites the text."""
    assert _read("chrome.runtime.getURL('lang/' + code + '.js')") == [
        ScriptPath("/lang/", ".js", url=True)
    ]
    assert _read("new URL('lang/' + code + '.js', import.meta.url)") == [UNKNOWN]
    assert _read("new URL(chrome.runtime.getURL('lang/' + code + '.js'))") == [UNKNOWN]


@pytest.mark.parametrize(
    "expression",
    [
        "name",
        "(a, 'b.js')",
        "name || 'a.js'",
        "name ?? 'a.js'",
        "() => 'a.js'",
        "x => x ? 'a.js' : 'b.js'",
        "tag`a.js`",
        "String.raw`a.js`",
        "'a.js'.toUpperCase()",
        "['a.js'][0]",
        "await 'a.js'",
        "'a' in table",
        "!'a.js'",
        r"'\101.js'",
        "'a.js' + new URL('b.js', import.meta.url)",
        "new URL('a.js', base)",
        # In a content script these are the address of the web page.
        "new URL('a.js', location.href)",
        "new URL('a.js', self.location)",
        "new URL('a.js', document.baseURI)",
        "new URL('a.js', '' + import.meta.url)",
        # A script can give these names another meaning.
        "String('a.js')",
        "encodeURI('a.js')",
        "new URL('a.js')",
        "new URL(name + '.js', import.meta.url)",
        "new URL('a.js', import.meta.url).pathname",
        "new URL('', import.meta.url)",
        "new URL('?worker', import.meta.url)",
        "chrome.runtime.getURL('a.js', extra)",
        "other.getURL('a.js')",
        "class extends /'/ {}",
    ],
)
def test_anything_else_is_unknown_as_a_whole(expression):
    assert _read(expression) == [UNKNOWN]


@pytest.mark.parametrize(
    "expression",
    [
        # A "+" in front makes a number of the text, and "++" counts.
        "+'a.js'",
        "'lang/' + name + +'.js'",
        "count++ + '.js'",
        "'lang/' + void +'.js'",
        "typeof +'a.js'",
        # "yield x" has the value the caller sends back.
        "yield 'a.js'",
        "yield 'lang/' + name + '.js'",
        "dev ? yield 'a.js' : 'b.js'",
        # These assign more than the value chosen.
        "path += dev ? 'a.js' : 'b.js'",
        "path ||= dev ? 'a.js' : 'b.js'",
        "path >>= dev ? 'a.js' : 'b.js'",
    ],
)
def test_text_that_does_not_keep_the_value_it_spells_is_unknown(expression):
    assert _read(expression) == [UNKNOWN]


@pytest.mark.parametrize(
    "condition", ["a == b", "a === b", "a != b", "a !== b", "a <= b", "a >= b", "path = dev"]
)
def test_a_condition_that_compares_or_plainly_assigns_still_chooses(condition):
    assert _read(f"{condition} ? 'a.js' : 'b.js'") == [ScriptPath("a.js"), ScriptPath("b.js")]


@pytest.mark.parametrize(
    "expression", ["...dev ? 'ab' : 'cd'", "... dev ? 'ab' : 'cd'", "...'ab'", "...('ab')"]
)
def test_a_spread_value_is_unknown(expression):
    """f(...'ab') is f('a', 'b'): neither argument is the text 'ab'."""
    assert _read(expression) == [UNKNOWN]


def test_a_word_in_a_string_is_text():
    assert _read("'typeof' + '.js'") == [ScriptPath("typeof.js")]
    assert _read("typeof name + '.js'") == [ScriptPath("", ".js")]


def test_a_line_break_in_a_template_is_a_line_feed():
    for line_break in ("\n", "\r\n", "\r"):
        assert _read(f"`a{line_break}b`") == [ScriptPath("a\nb")]


@pytest.mark.parametrize(
    "text",
    [
        "f('a.js'",
        "f('a.js)",
        "f(`a.js)",
        "f(/* 'a.js')",
        # "/" after ")" or "++" divides or opens a regular expression.
        "f((a + b) / 2 + 'a.js')",
        "f(i++ / 2 + 'a.js')",
        # In a classic script the rest of the line is a comment; in a module it is not.
        "f(x <!-- ? 'a.js' : 'b.js'\n)",
        "f(x\n--> ? 'a.js' : 'b.js'\n)",
        "f(x\n/* y */ --> ? 'a.js' : 'b.js'\n)",
        "f(" + "(" * 60 + "'a.js'" + ")" * 60 + ")",
        "f('a.js'" + " " * (script_paths._MAX_SPAN + 1) + ")",
    ],
)
def test_a_call_that_cannot_be_followed_is_not_read(text):
    assert script_paths.call_arguments(text, 1) is None


@pytest.mark.parametrize("word", ["of", "await", "yield", "table. in", "table.\nreturn"])
def test_a_slash_after_a_word_that_can_be_a_name_is_not_read(word):
    """After a name "/" divides, and the value here is 'x.dat'. After a keyword
    it would open a regular expression that hides 'x.dat'."""
    text = f"f({word} /1 ? 'x.dat' : 'x.dat' /1 ? 'a.js' : 'a.js')"
    assert script_paths.call_arguments(text, 1) is None


def test_a_line_comment_ends_where_the_line_does():
    """Not only at a line feed: the code after any line break still runs."""
    for line_break in ("\n", "\r", "\u2028", "\u2029"):
        assert _read(f"'a.js' // note{line_break} + rest") == [ScriptPath("a.js", "")]


def test_a_decrement_before_a_comparison_is_not_a_comment():
    assert _read("n-->0 ? 'a.js' : 'b.js'") == [ScriptPath("a.js"), ScriptPath("b.js")]


def test_reading_a_call_comes_off_the_allowance():
    allowance = script_paths.Allowance(0)
    before = allowance.left
    arguments, _ = script_paths.call_arguments("f('a.js')", 1, allowance)
    assert script_paths.values(arguments[0]) == [ScriptPath("a.js")]
    assert allowance.left == before - len("'a.js'")


def test_a_call_that_cannot_be_followed_costs_the_whole_span():
    allowance = script_paths.Allowance(0)
    before = allowance.left
    assert script_paths.call_arguments("f(" + "a " * script_paths._MAX_SPAN, 1, allowance) is None
    assert allowance.left == before - script_paths._MAX_SPAN


def test_nothing_is_read_once_the_allowance_is_spent():
    allowance = script_paths.Allowance(0)
    allowance.left = 3
    assert script_paths.call_arguments("f('a.js')", 1, allowance) is None
    assert allowance.left == 0
    assert script_paths.call_arguments("f('a.js')", 1, allowance) is None
    assert script_paths.property_value("'a.js', next", 0, allowance) is None
    assert allowance.left == 0


def test_a_call_is_read_to_its_closing_bracket():
    text = "importScripts('a.js', b); next()"
    arguments, end = script_paths.call_arguments(text, text.index("("))
    assert len(arguments) == 2
    assert text[end:] == "); next()"
    assert script_paths.call_arguments("f()", 1) == ([], 2)


@pytest.mark.parametrize(
    "argument, is_code",
    [
        ("'a.js'", True),
        ("name", True),
        ("...list", True),
        ("...[a, b]", True),
        (".5", True),
        ("-1", True),
        ("!x", True),
        ("/re/", True),
        ("...", False),
        ("?: all", False),
        (".*", False),
        ("<module>", False),
        ("=> x", False),
        (": string", False),
        ("* as x", False),
    ],
)
def test_text_that_cannot_start_an_expression_is_not_an_argument(argument, is_code):
    arguments, _ = script_paths.call_arguments(f"f({argument})", 1)
    assert script_paths.starts_an_expression(arguments[0]) is is_code


def test_a_property_value_ends_at_the_next_property():
    for text in ("'a.js', world: 'b.js'}", "'a.js'}", "'a.js'; next('b.js')", "'a.js'"):
        assert script_paths.values(script_paths.property_value(text, 0)) == [ScriptPath("a.js")]
    assert script_paths.property_value(", next", 0) == []
    assert script_paths.property_value("'a.js", 0) is None


def test_a_file_list_is_read_item_by_item():
    value = script_paths.property_value(
        "['a.js', dir + 'b.js', , {file: 'c.js'}, {code: 'run()'}, ...more,], world: 'MAIN'", 0
    )
    assert [script_paths.values(item) for item in script_paths.list_items(value)] == [
        [ScriptPath("a.js")],
        [ScriptPath("", "b.js")],
        [ScriptPath("c.js")],
        [UNKNOWN],
        [UNKNOWN],
    ]


@pytest.mark.parametrize(
    "text",
    ["names", "pick(['a.js'])", "dev ? ['a.js'] : ['b.js']", "['a.js'].concat(more)", "['a.js'"],
)
def test_a_value_that_is_not_one_written_list_has_no_items(text):
    value = script_paths.property_value(text, 0)
    assert value is None or script_paths.list_items(value) is None
