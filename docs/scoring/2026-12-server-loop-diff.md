# A loop that tries servers in turn gives Needs review (December 2026)

The severity of one code rule goes from critical to error. No other rule and no
table changes. ScoringEngine stays `2.4.20` and the inventory version stays `7`.
The decision version is `2.12.0`.

## Change

- `c2.infrastructure.fallback_loop` matches a loop that asks one server after
  another until one answers. A client with spare servers does the same, so a match
  alone now gives Needs review and no longer Block.
- The match shows a request and no code that runs. It no longer counts as code
  loaded from outside.
- The purpose-mismatch gate, which pairs a read with a send, counts this request as
  it counts every other request. Close to a form, typed keys or a password read it
  still gives Block.

A saved report keeps the severity its match had. One with two or more scripts keeps
its Block until the extension is scanned again.

## After

The saved scans and the crafted test packages, decided by the old and the new code
from the same Semgrep answers of one live run, and older saved reports opened with
both:

| | Decided | Verdicts moved |
|---|---:|---:|
| Saved scans | 264 | 0 |
| Crafted test packages | 63 | 1 |
| Older saved reports | 264 | 0 |

The one that moved holds a match of this rule and no read close to it. It goes from
Block to Needs review. Everything else stays the same, except the decision version
and the fingerprint of the rule file.

## Limits

A match does not show which servers are contacted or what they answer.
