# A payment address gives Needs review (December 2026)

The severity of one code rule goes from critical to error. No other rule and no
table changes. ScoringEngine stays `2.4.20` and the inventory version stays `7`.
The decision version is `2.14.0`.

## Change

- `banking.auto_transfer.silent_payment` matches a request whose address has a
  payment word. A shop's own checkout does the same, and the code does not show
  whether the person confirmed it. A match now gives Needs review and no longer
  Block.
- The rule leaves the list of patterns that give Block beside a second sign.
- Its request counts as an ordinary request in the purpose-mismatch gate, which pairs
  a read with a send. Close to a form, typed keys or a password read it still gives
  Block, now in a package with one script too.

A saved report keeps the severity its match had. One with two or more scripts keeps
its Block until the extension is scanned again.
