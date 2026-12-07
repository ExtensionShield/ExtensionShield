# The remote-script rule needs a visibly remote address (December 2026)

ScoringEngine `2.4.10`. 38 bundled Semgrep rules (was 36).

## What was wrong

`c2.exfiltration.dynamic_script_loading` is CRITICAL and is one of the findings
that lets the PURPOSE_MISMATCH gate block on its own, with the reason "Loads and
runs code from a remote/external source". It matched three things that are not
remote code:

- `s.src = chrome.runtime.getURL('inject.js')`: a page bridge that loads a file
  shipped in the package.
- `new Function('return this')()`: the global-object shim bundlers emit.
- any other `eval(...)` or `new Function(...)`, which
  `banking.obfuscation.eval_newfunc` already reports.

A first labeled benign set (60 widely used store extensions chosen by the owner,
scanned offline) was blocked 9 times. This rule was a block reason in 8 of the 9.

## Change

- `dynamic_script_loading` fires only when the script `src` is a string or
  template that starts with `http://`, `https://` or `//`. The `document.write`
  and `innerHTML` forms are unchanged. `eval` and `new Function` are removed
  from it.
- New `c2.exfiltration.script_src_unresolved` (WARNING): the `src` is a variable
  or expression and not a `runtime.getURL` / `extension.getURL` call. The
  destination is not visible in the code, so it is a review signal and cannot
  block.
- New `c2.exfiltration.decoded_code_execution` (CRITICAL): `eval` or
  `new Function` applied directly to `atob`, `unescape` or
  `String.fromCharCode` output. PURPOSE_MISMATCH blocks on it with the reason
  "Decodes hidden text and runs it as code".

## Verdict diff, offline

Benign set, 60 packages (one is refused by the 10,000-file archive limit):

| Verdict | Before | After |
|---|---:|---:|
| BLOCK | 9 | 3 |
| NEEDS_REVIEW | 50 | 56 |
| ALLOW | 0 | 0 |

The 3 that remain are blocked by other rules: the keyword match on HIGH findings
in CRITICAL_SAST, and the keystroke-plus-send pair in PURPOSE_MISMATCH. One of
the 3 has an unstable offline code scan and read NEEDS_REVIEW in one run.

Saved cohort, 96 packages:

| Verdict | Before | After |
|---|---:|---:|
| BLOCK | 26 | 22 |
| NEEDS_REVIEW | 65 | 69 |
| ALLOW | 5 | 5 |

The 4 that moved were blocked only by this rule. Three load a packaged file
through `runtime.getURL` or contain only the bundler shim. One sets `src` from a
variable and now carries `script_src_unresolved`. The two obfuscation fixtures
that run `eval(atob(...))` stay BLOCK through the new rule. The practice models
agree with the live verdict on every package in both sets.

## Stored reports

A stored report keeps the findings of the scan that produced it. A block from
the old rule stands until that extension is scanned again.
