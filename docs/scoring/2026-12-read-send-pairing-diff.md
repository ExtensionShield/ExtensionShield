# A read and a send pair up only in the same file (December 2026)

ScoringEngine `2.4.12`.

## What was wrong

PURPOSE_MISMATCH blocks when an extension reads secrets or key presses and also
sends data out, with the reasons "Reads secret or credential values and sends
data to external servers" and "Captures keystrokes and transmits them
externally". The two halves were matched anywhere in the package.

On the benign set a large extension was blocked because one content script has
an Escape-key handler for a popup and another, unrelated file makes periodic
requests. The reason stated a connection the scan had not seen.

## Change

The read and the send pair into a block only when at least one of each was found
in the same file. In different files the gate warns instead: "… in one file and
sends data externally from another — review whether the two are connected".
A finding with no file recorded still pairs.

The same test decides whether a read-plus-send counts as corroboration for a
standalone finding such as `cookie_exfiltration`.

## Verdict diff, offline

Benign set, 60 packages (one refused by the 10,000-file archive limit):

| Verdict | Before | After |
|---|---:|---:|
| BLOCK | 2 | 1 |
| NEEDS_REVIEW | 57 | 58 |
| ALLOW | 0 | 0 |

The one that remains has a form read and an encoded send in the same bundled
content script. Same-file is real but weak evidence in a single bundle; telling
it apart from theft needs data-flow analysis, which this scanner does not do.

Saved cohort, 96 packages: 18 BLOCK / 73 NEEDS_REVIEW / 5 ALLOW before and
after. No verdict, score or gate changes, so every existing block of this kind
already had both halves in one file.
