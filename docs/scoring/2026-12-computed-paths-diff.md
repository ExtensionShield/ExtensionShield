# A script path built in the source is read where the text fixes it (December 2026)

ScoringEngine `2.4.19`. Code inventory `6`. This is the before/after record for
the change (ADR 0003 §7).

## What was wrong

The code inventory resolved a script reference only when it was a single string
literal. Anything else was recorded as "a computed path". That is unaccounted
code, which keeps coverage partial and so blocks ALLOW. Three different things
were swept up together:

- a path the source spells out in pieces, such as
  `chrome.runtime.getURL("js/a.js")`, `new URL("worker.js", import.meta.url)` or
  `dev ? "a.js" : "a.min.js"`;
- a file name with one unknown part in a fixed folder, such as
  `files: ["layouts/" + id + ".js"]`;
- text that is not a reference at all: `import(...)` inside an error message, a
  method named `import`, `"file://"` in a string.

On the 59 benign packages the scan accepts there were 1,025 of these, in 38
packages. The earlier note counted 1,028 in 39: it included the one package the
scan refuses for its size, which has 3.

## Change

The inventory now reads the call (`core/analyzers/script_paths.py`). Nothing is
run.

- **A value the text fixes is resolved like a literal.** String and template
  literals joined with `+`, both sides of `? :`, `chrome.runtime.getURL(x)` and
  `new URL(x, import.meta.url)` around them, and `{file: x}` in a file list.
  Each value is then looked up as before: packaged, absent or remote.
- **A `chrome.scripting` or `tabs.executeScript` file with an unknown part is
  covered** when it starts in a known folder, ends in `.js`, `.mjs` or `.cjs`,
  and at least one packaged file fits. Chrome reads these as file paths under
  the package root, not as URLs (`Extension::GetResource`). It takes no `..`,
  no backslash and no absolute path, and it does not end the path at `?` or
  `#`. So whatever the unknown part holds, the file that loads is in the
  package and its name ends in a script extension. Every packaged file that
  fits is counted as code, and the scan has to analyse each of them: one that
  Semgrep did not read keeps coverage partial, as before. The reference is
  reported as a pattern (`pattern_references` in the coverage record) and is
  not counted as code itself.
- **`importScripts`, `import()` and `Worker` are resolved only when the whole
  value is known.** They take URLs. A `?` or `#` in the unknown part would cut
  the ending off, so a fixed folder and ending do not pin the file.
- **Text that cannot be a call or a property name is not a reference.** An
  argument that cannot begin an expression (`import(...)`, `import(?:`), a
  method definition (`import(x) {`), and `file:` straight after a quote or
  inside a regular expression.

Still unaccounted, unchanged: a path held in a variable or returned by a call,
a path with no fixed folder or no script ending, a path with `..` in it, a URL
around an unknown part, bare module names, `data:` and `blob:` scripts, remote
scripts and inline code.

The reader gives up instead of guessing. Text it cannot follow leaves the
reference unaccounted: a call that is never closed, a `/` that could divide or
open a regular expression, an HTML-style comment (`<!--`), an argument longer
than 50,000 characters. A value is unknown as a whole when anything other than
`+` and `? :` acts on it. That includes a `+` used as a sign (`+"a.js"`),
`yield`, a spread (`..."ab"`), an assignment such as `+=` in front of `? :`,
and text joined on after `new URL(...)`. `new URL(x, base)` is read only when
the base is `import.meta.url`, the module's own address. `location` is not
read: in a content script it is the address of the web page.

### One difference from the plan

The plan kept "a path built from network or storage data" unresolved. The
inventory cannot tell where a value comes from. For a `chrome.scripting` file
it does not have to: a name that arrives in a message or from storage can only
pick among the packaged scripts in that folder, and all of them are analysed.
For `importScripts`, `import()` and `Worker`, any unknown part keeps the
reference unaccounted, wherever it comes from.

## The lookup reads a reference the way the browser does

Reading more values in full sends more references to the lookup. A reference
the lookup does not find is listed as absent and is not counted, so the lookup
has to find every file the browser would:

- A URL loses the control characters and spaces around it and the tabs and
  line breaks in it, and a backslash is a `/`. `ht<tab>tps://...` is remote.
- Windows and macOS open a file whatever the case of its name, and Windows
  drops dots and spaces from the end. A missing path is matched to a packaged
  file name that way.
- A `chrome.scripting` path is a file name, so `%41` and `#` in it are part of
  the name.
- A `filesystem:` address is unaccounted, as a `blob:` one is.
- A name longer than a file name can be is unaccounted. Before, the lookup
  raised on it and the code scan failed with it: a page with one such script
  tag was scored without any code findings.

Manifest paths are file names and are read as written. No package in either
set has such a reference: the inventory of all 155 is the same with and without
these two commits.

## The reader spends a bounded time on a file

A call is read in one pass of at most 50,000 characters, and a file can open a
call on every line. The calls in one file share an allowance: the file's length
plus four passes. A call that cannot be followed costs a whole pass. A call
there is no allowance left for is not read and is recorded as a computed path,
so running out can only keep coverage partial. A path of more than 1,000 tokens
is unknown. A `chrome.scripting` pattern is looked up once, and no more than
200 distinct patterns in one package.

Of the 9,497 script files in both sets none runs out, and the heaviest uses 22%
of its allowance. The inventory of all 155 packages is the same with and
without this commit. Two megabytes of text built to be slow (a call left open
on every line) read in about two seconds. Without the limit, half a megabyte
did not finish in five minutes.

## The reader was checked against a JavaScript engine

A generator writes random expressions from the pieces the reader knows
(literals, templates, `+`, `? :`, `getURL`, `new URL`) mixed with ones it has
to refuse (other operators, calls, regular expressions, comments, keywords used
as names). Node evaluates each one under several settings of the unknown names.
The check fails when Node produces a value the reader's answer does not allow:
a value read in full that differs, or a start or an end that does not fit.

The first runs found four misreadings: a `+` used as a sign, the same after
`void` or `typeof`, text joined on after `new URL`, and a line break inside a
`new URL` argument. Reading the code again with those in mind found five more
of the same kind: `yield`, `+=` in front of `? :`, a `/` after a word that can
be a name (`of`, `await`), a spread argument, and a backslash in a `new URL`
argument. All nine are fixed and each is kept as a unit test.

The final reader agrees with Node on 240,000 generated expressions. Of those,
11,439 were not valid JavaScript and were left out. It read 45,690 in full and
51,283 in part, and gave the rest up as unknown.

The generator and the checker are kept with the test sets, outside the
repository.

## Builds

Five commits, in this order:

1. **Floor.** The coverage version ALLOW requires
   (`signal_pack.CODE_INVENTORY_VERSION`) goes from 5 to 6, and ScoringEngine to
   `2.4.19`. Nothing else.
2. **Inventory 6.** The version the inventory implements and stamps
   (`code_inventory.INVENTORY_VERSION`) goes from 5 to 6, with the reader and
   the pattern rule.
3. **Lookup.** The lookup changes above except the last, under the same
   version.
4. **Reading limit.** The allowance above, under the same version.
5. **Long names.** The last lookup change above, under the same version.

| Label | Tree | Implements | Requires |
|---|---|---|---|
| Baseline | `9a6baf5` | 5 | 5 |
| Rollback build | commit 1 only | 5 | 6 |
| Full build | all five commits | 6 | 6 |

The rollback build is what gets deployed if inventory 6 has to be withdrawn. The
floor is never lowered (ADR 0005 §1.4).

## Rollback build acceptance

`tests/test_coverage_floor.py` runs unchanged on both builds. On the exact
rollback tree (confirmed in the run header: implements 5, requires 6) all 11
pass:

- a saved claim under version none, 1, 5 or 7 is NEEDS_REVIEW, so an ALLOW
  saved under inventory 5 is not revived;
- the analyzer stamps the version it implements (5), never 6;
- a clean fresh scan is NEEDS_REVIEW, because its stamp is below the floor;
- a UTF-16 page with an inline script is NEEDS_REVIEW;
- a package whose only script reference is a computed `chrome.scripting` path
  in a known folder is NEEDS_REVIEW there, and ALLOW on the full build;
- a script URL with an unknown part is NEEDS_REVIEW on both builds;
- control: a claim stamped 6 is still ALLOW.

A report saved under inventory 5 is served with coverage `outdated` and
`current: false` (`tests/api/test_code_coverage_view.py`), which the report
page shows as "Rescan needed" (#349). The floor stored with the scan history
only rises (`tests/api/test_scan_history.py`).

## References resolved

Inventory 5 against inventory 6 on the same extracted packages. Nothing is
scanned here, so these numbers do not depend on Semgrep.

| | Benign, 59 scanned | Saved cohort, 96 |
|---|---|---|
| References recorded as a computed path | 1,025 → 775 | 448 → 364 |
| Packages with one or more | 38 → 35 | 23 → 19 |
| Packages with no unaccounted code | 20 → 23 | 72 → 76 |
| Patterns covered | 3, in 2 packages | 6, in 3 packages |
| Files added to or dropped from an inventory | 0 | 0 |
| New unresolved or remote entries | 0 | 0 |
| References newly listed as absent | 0 | 0 |

250 of the 1,025 are resolved (24%), and 84 of the 448 in the cohort (19%). The
3 in the package the scan refuses would be resolved too.

What resolved them, with the mechanisms switched off one after another so that
each reference is counted once:

| | Benign | Cohort |
|---|---|---|
| Text that is not a reference | 117 | 77 |
| A value read in full | 130 | 1 |
| A covered pattern | 3 | 6 |

The reduction is concentrated. The 250 are in 19 packages and 126 of them in
one; the 84 are in 12 packages and 41 of them in one.

By loader on the benign set, as distinct entries: `import()` 126 → 72,
`chrome.scripting` file lists 84 → 81, `tabs.executeScript` 31 → 29, `Worker`
59 → 58, `importScripts` 16 → 16.

No inventory gained or lost a file: every script a pattern names was already
counted by its extension.

### Covered patterns, checked by hand

Every pattern the two sets contain, read in the source:

| Set | Where | Shape | Scripts it can name | Rest of the folder |
|---|---|---|---|---|
| Benign and cohort | a wrapper around `chrome.scripting.executeScript` | folder, fixed prefix, version, `.js` | 1 | 11 scripts, 2 source maps |
| Benign | `chrome.scripting.executeScript` | `layouts/` + id + `.js` | 167 | nothing else |
| Benign | the same call | `imeconfigs/` + id + `.js` | 52 | nothing else |
| Cohort | a wrapper around `tabs.executeScript`, 2 references, one with the name taken from a message | folder + name + `.js` | 17 | nothing else |
| Cohort | the same wrapper, 2 references | same folder, fixed prefix, one word, `.js` | 2 each | as above |
| Cohort | `registerContentScripts`, `js` list | folder + two unknown parts + `.js` | 68 | nothing else |

The fourth row holds the case the plan would have kept unresolved: the name
arrives in a message. It can only pick one of the 17 scripts in that folder, and
the scan has to analyse all 17.

## Verdict diff, offline

Both sets through the scan workflow on the last code commit, bundled rules, no
provider keys, outbound requests blocked.

| Set | BLOCK | NEEDS_REVIEW | ALLOW |
|---|---|---|---|
| Benign, 60 | 0 → 0 | 57 → 57 | 2 → 2 |
| Saved cohort, 96 | 15 → 15 | 69 → 69 | 12 → 12 |

One benign package is refused for its size (over 10,000 files), as before. No
verdict changed, so there is no new ALLOW to check by hand. No package entered
or left BLOCK. The three models agree on every package.

Coverage became complete for three packages. Their score is no longer capped
at 65, and each is still reviewed for a reason that is not coverage:

| Package | What is read now | Scripts, all analysed | Score | Still reviewed because |
|---|---|---|---|---|
| In both sets | `js: [{file: "/inject/…"}]` and `files: ["/inject/…"]`, read in full | 9 | 65 → 84 | purpose-mismatch gate |
| Benign | the `layouts/` and `imeconfigs/` patterns above | 226 | 65 → 78 | purpose-mismatch and sensitive-exfil gates |
| Cohort | `async import(data) {`, a method named `import` | 5 | 65 → 99 | two review rules, below |

The cohort package at 99 has no gate. Two rules of the governance rulepack
review it: its code sends data and the store listing could not be read, and it
contacts endpoints the listing does not declare. Offline there is no listing.
With one, the first rule does not fire and the second may not, so this package
can reach ALLOW in production. The only thing inventory 6 changes for it is the
method named `import`.

Two more packages have no unaccounted code left (`import(` inside message text,
a method named `import`). Semgrep does not finish all of their files, so their
coverage stays partial and their verdict and score do not move. Each has a gate
as well, so it is reviewed either way.

### Scores that moved in the full run

Twelve scores moved in the full run, in eleven packages (one is in both sets).
Semgrep can time out on a file while the machine is busy, and a file it did not
finish moves a score by a few points. Each package was scanned again on its own,
on the baseline tree and on this one:

- the three packages above change, by the same amount every time;
- seven come out the same on both trees;
- one differs by a point from run to run on either tree (52 or 53).

One of the seven stood at 65 in the benign baseline and is 83 here. On its own
it is 83 on both trees, and the cohort baseline has the same package at 83. The
baseline run had not finished 2 of its 58 files.

## Not verified

- **Chrome was read, not run.** How `chrome.scripting` and `tabs.executeScript`
  turn a path into a file comes from Chromium's source. No extension was loaded
  in a browser to confirm it.
- **Production verdicts.** Both runs are offline, where there is no store
  listing. One cohort package can reach ALLOW with one (above). Nothing else
  about production was measured.
- **How many saved ALLOWs production holds.** Each one is served as "Rescan
  needed" until the package is scanned again.
- **Scan time on the production host.** On the test machine the inventory takes
  about the same time on both trees: 55 seconds for the benign set and 36 for
  the cohort.

## Limits

This frees few packages. 35 of the 59 benign packages still have a computed
path, 775 references in all. 472 of them are a path held in a variable or a
property, 106 are what a call returns and 87 are a list with such an item in it.
Reading those takes following a value through the code, which this reader does
not do.

The reader takes `chrome`, `browser`, `URL` and `import.meta.url` to be the
browser's own. Every `files:` and `js:` list in a file that calls the scripting
API is read as a file list, which can count more code, never less.

## Rollback

Deploy the rollback build. Do not revert the floor and do not deploy a build
older than `4fa2837`. On the rollback build no fresh scan is ALLOW, and an
ALLOW the full build stamped stays valid (ADR 0005 §1.4). If inventory 6 is
withdrawn because it read something wrongly, those ALLOWs are withdrawn by
raising the floor to 7.

Triggers: scan error rate up more than 2 points over the prior 7 days, p95 scan
time up more than 25%, or a verdict change outside this record.
