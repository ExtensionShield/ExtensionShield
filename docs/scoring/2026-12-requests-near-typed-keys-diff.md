# A request close to typed keys counts as a send (December 2026)

No rule or table change. ScoringEngine stays `2.4.20` and the inventory version
stays `7`. The decision version is `2.10.0`.

## Change

- The purpose-mismatch gate pairs a read with a send when both are close together
  in one file, or in one module of a bundled file.
- A request close to typed keys or a password read always counts as a send. A
  request here is a call to an outside API, a request with credentials, a
  WebSocket or an unusual hardcoded domain.
- For a form alone nothing changes, because a request is the ordinary way to send
  one.
- The report names the request among its evidence.

A saved report is decided again when it is opened, from the places in the code it
recorded. A report that recorded no places keeps its verdict.

## After

The saved scans and the crafted test packages, decided by the old and the new
code from the same saved Semgrep answers, and older saved reports opened with
both:

| | Decided | Verdicts moved |
|---|---:|---:|
| Saved scans | 264 | 0 |
| Crafted test packages | 63 | 0 |
| Older saved reports | 264 | 0 |

One saved scan, a Block before and after, names more requests as evidence.
Everything else in the saved scans stays the same, except the decision version.

## Limits

Close together is not a trace. The gate does not show that the value typed is the
value sent.
