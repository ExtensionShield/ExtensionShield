# Protected-service findings with a code basis, and traced flows counted: policy version 3 (December 2026)

Policy version `2` becomes `3` (`3+1e0fb3a46940`), `DECISION_VERSION` `2.5.0`
becomes `2.6.0`. ScoringEngine stays `2.4.20`. The bundled and flow rule files
are unchanged. On the frozen sets no verdict, deciding row, dimension level or
coverage changes.

## Before

- **Protected-service findings.** The protected-service detector reads the
  manifest and the code: a protected service's host, a request override, a
  screenshot capture, credential handling, a send to a listed third-party
  service and identity keywords. Its signals carried no evidence, so every
  protected-service rule that fired was recorded as resting on a declaration
  (`declared`), also when the fact it rested on was found in the code.
- **Traced flows.** Under policy version 2, `page_data_sent_out` and
  `page_data_relayed_out` were report-only: no assessment counted them, and the
  stored finding row showed level `none`, with the level they would have
  (`concern`) under `report_only_level`
  ([record](2026-12-flow-rules-diff.md)).

## Change

1. **A code basis for protected-service findings.** The detector notes which
   of its facts it found in the code (the text of Semgrep's findings, or the
   network domains found in the code) and which came from the manifest alone.
   A signal for a fact found in the code carries the scan's code evidence, as
   the code-pattern signals do, and the evidence index keeps that link. A rule
   that rests on such a signal records `static_indicator`. A rule that rests on
   manifest facts alone, such as a host permission or a declared scripting
   permission, still records `declared`.
2. **Policy version 3.** Policy version 3 is policy version 2 without
   `report_only` on the two flow claims; nothing else changes. A traced flow is
   `static_flow` evidence of a `high`-impact governance claim, so it is a
   `concern` and is counted: a scan with one needs review (row R4) unless a
   stronger row applies. `policy-2.json` stays beside `policy-3.json` for the
   records pinned to it.
3. **Verifier.** The independent verifier accepts policy version 3. The
   conformance cases cover it as they cover versions 0 to 2, including the
   same traced flows decided under both: report-only under policy 2, a concern
   under policy 3.
4. **Stored reports.** A stored report is decided again from its saved
   evidence when it is read. A report saved with the flow fields (since policy
   version 2) that holds a traced flow is served with the flow counted. Saved
   rule signals are read as saved, so a stored protected-service finding keeps
   the basis it was saved with until the package is rescanned. The verdict
   counts of `/api/statistics` count a report once it has been decided under
   decision version `2.6.0`, that is, once it is scanned again.

## After

Every frozen package was scanned again as an upload and, where a store listing
was recorded, as a store scan: 266 scans, 264 of them decided. Semgrep's output
was replayed from recordings, store downloads and the model clients were
stubbed, and every outside connection was refused. The policy version 2 code
and this change ran on the same recordings.

| Change | Scans | Verdict, row, level or coverage moves | Findings that change |
|---|---|---|---|
| Protected-service code basis | 266 | 0 | 20 in 8 scans: `declared` to `static_indicator` |
| Traced flows counted | 266 | 0 | 10 in 10 scans: report-only to `concern` |

- **Code basis.** The 20 findings are 14 protected-service blocks and 6
  reviews. Their levels do not change: each block already had a grant from the
  declaration, and a high-impact finding on a code pattern is a concern, the
  level its grant gave.
- **Traced flows.** All 10 are `page_data_sent_out`, in crafted test packages
  that were already blocked or held for review by other findings. No real
  package in the frozen sets has a traced flow.
- **Verifier.** The verifier agrees with every decided record, under policy
  version 3 and, for the records made before this change, under policy
  version 2.
- **Rollback path.** The same scans through the LangGraph path give the same
  status, verdict and deciding row as the typed path on all 266.

## Limits

- No catch rate is claimed. The scans with a traced flow are crafted test
  packages, which are not independent labels.
- ADR 0005 §3 asks a report-only trial to report incremental findings against
  the bundled rules, false positives on a hand-reviewed sample, runtime per
  package and upkeep. On the frozen sets the flow rules add findings only in
  crafted packages, so no false-positive rate on real packages can be stated
  from them. Runtime and upkeep are in the
  [policy version 2 record](2026-12-flow-rules-diff.md). Flows recorded by
  production scans while the claims were report-only were not reviewed for
  this change.
