# A request with an address and a user id gives Needs review (December 2026)

The severity of one code rule goes from critical to error. No other rule and no
table changes. ScoringEngine stays `2.4.20` and the inventory version stays `7`.
The decision version is `2.11.0`.

## Change

- `c2.exfiltration.url_and_userid` matches a request that sends an address together
  with other fields. A save-for-later button does the same, so a match alone now
  gives Needs review and no longer Block.
- The purpose-mismatch gate, which pairs a read with a send, counts this request as
  it counts every other request. Close to a form, typed keys or a password read it
  still gives Block.
- When the only send of a package is an ordinary request, a form read close to it
  gives Block. A match of this rule elsewhere in the package no longer changes that.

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

A match does not show what the values are or who receives them.
