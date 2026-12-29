# Traced read-then-send flows, report-only: policy version 2 (December 2026)

Policy version `1` becomes `2` (`2+b51693ecbf4d`), `DECISION_VERSION` `2.4.0`
becomes `2.5.0`. ScoringEngine stays `2.4.20`. The bundled rule file is
unchanged; a second rule file, `config/flow_semgrep_rules.yaml`, is added. On
the frozen sets no verdict, deciding row or dimension level changes, and none
can: the two new claims are report-only.

## Before

After policy version 1, a read of a cookie, the clipboard or the page's text,
matched on its own, is a note. The read is a concern or a violation only when
the purpose-mismatch gate joins it to a send: `secret_sent_out`,
`keystrokes_sent_out` and `malicious_behavior_confirmed`, and the cross-file
`secret_read_with_send` and `keystrokes_with_send`. Those joins cover password
and form reads and key listeners. A cookie or clipboard read passed to
`sendBeacon`, an image address or a WebSocket was joined by nothing: three
crafted test packages that do exactly that were held for review only by listing
and disclosure claims.

## Change

1. **Rules.** Two Semgrep taint rules (`flow.page_data.sent_to_network`,
   `flow.page_data.sent_to_extension`) follow data from `document.cookie`, a
   clipboard read, or the page's `innerText`, `innerHTML`, `outerHTML` or
   `textContent` to `fetch`, `XMLHttpRequest`, `WebSocket`, `sendBeacon`, an
   image `src`, jQuery and axios requests, or to `runtime.sendMessage` and a
   `runtime.connect` port. Encoding on the way (`btoa`, string building) keeps
   the trace. An address built by `runtime.getURL()` points into the
   extension's own package and stops it. Taint is followed within one
   function.
2. **A separate run.** The flow rules run in their own Semgrep run over the
   content and background scripts the manifest declares and the scripts its
   popup and options pages load by script tag. Module imports are not
   followed. (A later change traces every script of the package.) Each file is
   traced up to 256 KB
   (`scanning.flow_max_file_size_kb`); a larger file is listed in
   `flow_coverage.too_large` and not traced. The bundled rules still scan every
   script. The flow findings (`flow_findings`) and coverage (`flow_coverage`)
   are kept apart from the bundled-rule findings, so no code that reads rule
   messages sees them, and a flow rule that times out never makes the scan's
   coverage incomplete. A setting (`scanning.flow_rules_enabled`) turns them off.
3. **The gate.** The purpose-mismatch gate records two conditions:
   `data_sent`, a traced send in a script other than a background script, and
   `data_relayed`, a content script that passes page data in a message while a
   background script sends data out (a bundled-rule send or a traced one).
   (A later change counts a traced send in any script.) The
   gate's decision and reasons do not change, and an allowing gate still
   records them.
4. **Claims.** `page_data_sent_out` and `page_data_relayed_out` (governance,
   `high`, from `dataflow`, so graded a concern) are **report-only**: no
   assessment counts them, and the stored finding row shows level `none` with
   `report_only` and `report_only_level` (`concern`). Removing the
   `report_only` key from a claim is the switch to enforcing, and it needs a
   new policy version.
5. **Stored reports.** A report saved before this has no flow fields. The read
   path and the replay tool read their absence as no traced flow, so stored
   reports keep replaying.

`policy-1.json` stays beside `policy-2.json` for records pinned to it.

## After

Fresh captures with the real Semgrep, saved store listings, no network, no
model and no VirusTotal, compared with captures of the same packages by the
policy version 1 code, made in the same session.

| Set | Decided | Verdict or row moves (report-only) | Dimension level moves | With a traced flow |
|---|---|---|---|---|
| Known-good packages | 59 | 0 | 3 | 0 |
| Cohort (store and crafted packages) | 96 | 0 | 2 | 10, all crafted |

- **Report-only holds by construction.** Deciding every bundle again with the
  flow conditions removed gives the same verdict, row, levels, coverage and
  deciding findings on all 155.
- **The level moves are Semgrep timing.** In each of the five, the bundled
  rules finished different files in the two runs; none has a traced flow.
- **Enforcing pass.** The same evidence, decided with the two claims counted,
  moves no verdict and no row on either set. Every crafted package with a
  traced flow was already held by another concern, and the three crafted
  packages above now carry a code-based concern among their deciding reasons.
  The six packages blocked by joined claims stay blocked by the same claims.
- **Known-good matches.** Before the `runtime.getURL` stop, one known-good
  package matched: it reads a cookie to build a `blob:` address inside its own
  package and fetches it. After it, none matches.

## Limits

- **Cost.** Measured in the same session, the second run took the known-good
  capture from 605 to 684 seconds (13 percent more) and the cohort capture
  from 440 to 507 seconds (15 percent more).
- **Coverage.** The flow run's coverage, including files over the size cap and
  files it does not finish, is recorded in `flow_coverage`. Taint is followed
  within one function; the cross-file condition is a join of two facts, not a
  trace.
- No catch rate is claimed. The packages with a traced flow are crafted test
  packages, which are not independent labels.
