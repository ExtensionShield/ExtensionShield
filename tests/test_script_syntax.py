"""``script_syntax`` reports a syntax error only where no reading of the text
can be a valid script. Every valid script must pass."""

import pytest

from extension_shield.core.analyzers.script_syntax import certainly_not_a_script

VALID_SCRIPTS = [
    "",
    "chrome.runtime.onMessage.addListener((m) => fetch(m.url));\n",
    "#!/usr/bin/env node\nrun()\n",
    "class A extends B {\n  #x = 1; static { this.y = 2 }\n  get v() { return this.#x / 2 }\n}\n",
    "@decorate\nclass A {}\n",  # decorators, which some engines parse
    "const r = /a\\/b[/]/g.test(s); let t = `a${b}c`;\n",
    "for (const x of y) { if (x) /re/.test(x) }\n",
    "x = a\n/2/g\n",
    "a.return / 2 / 3\n",
    "<!-- hidden\nfetch('https://x.example/a').then(r => r.text())\n",
    "a = 1\n--> a comment at the start of a line\n",
    "var s = 'don\\'t'; a /* c\n */ b\n",
    "import x, {y as z} from 'm'; export default async function f() { await g(); }\n",
    "label: { break label }\nobj = { get a() { return 1 }, set a(v) {}, async b() {} }\n",
    "a = 1.5e3 + .5 + 0xFFn + 1_000; b = c?.d ?? e?.[0]; f = g ? .5 : 1\n",
    "f(...args); [...a] = b\n",
    "tag`text` + `${a}`\n",
    "x = {}\n.toString()\n",
    "var \\u0061 = 1, a\\u0062 = 2\n",
    "var café = 1, ℘ = 2\n",
    "/* MIT License\n * Copyright (c) 2020 Example\n */\n",
    "Source:\nhttps://example.test/lib.js\nload()\n",
    "com\nnet\norg\n",
    "third_party/lib/web/bundle-name.js\n",
    "[1, 2, 3,]\n",
    "({\"a\": 1})\n",
    "var a\u30fbb = 1\n",
    "var a\uff65b = 1\n",
    "var \U00011f04 = 1\n",
    "console.log(1) /*\n*/ --> notes\n",
    "console.log(1) /*\n*/ /* x */ --> notes\n",
]

NOT_SCRIPTS = [
    "MIT License\n\nCopyright (c) 2020 Example\n",
    "# Title\n\nSome text.\n",
    "Don't use this.\n",
    "body { color: red; }\n",
    ".a{color:red}.b{margin:0 auto}",
    ".x\\=\\={display:flex}",
    "@import url(a.css);\n",
    '{\n  // a comment\n  "type": "object"\n}\n',
    "/* not closed\n",
    "a = 'not closed\n",
    "Copyright © 2020\n",
    "x = .a\n",
    "a \u2192 b\n",
    "\u201cquoted\u201d\n",
    "console.log(1) /* x */ --> not a comment here\n",
]


@pytest.mark.parametrize("text", VALID_SCRIPTS)
def test_a_valid_script_is_never_reported(text):
    assert not certainly_not_a_script(text)


@pytest.mark.parametrize("text", NOT_SCRIPTS)
def test_text_with_a_certain_syntax_error_is_reported(text):
    assert certainly_not_a_script(text)
