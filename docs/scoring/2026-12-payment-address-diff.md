# A payment address gives Needs review (December 2026)

The severity of one code rule goes from critical to error, and the rule matches more
addresses. No other rule and no table changes. ScoringEngine stays `2.4.20` and the
inventory version stays `7`. The decision version is `2.14.0`.

## Change

- `banking.auto_transfer.silent_payment` matches a request whose address has a
  payment word. A shop's own checkout does the same, and the code does not show
  whether the person confirmed it. A match now gives Needs review and no longer
  Block.
- The rule leaves the list of patterns that give Block beside a second sign.
- Its request counts as an ordinary request in the purpose-mismatch gate, which pairs
  a read with a send. Close to a form, typed keys or a password read it still gives
  Block, now in a package with one script too.
- The rule matches an address that begins with a payment word. It now also matches
  one that holds such a word as a whole word, in a written-out address or in the
  name of the variable. It keeps its id.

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

The one that moved holds a match of this rule and no other sign of harm. It goes
from Block to Needs review. Two more of the crafted packages hold a match now and
stay at Needs review. In the live run on 139 real packages the new pattern matched
nothing and ran out of time on no file.

## Limits

A match does not show who is paid or whether the person confirmed it.
