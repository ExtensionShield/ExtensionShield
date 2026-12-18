# A bare code-pattern match is a note: policy version 1 (December 2026)

Policy version `0` becomes `1` (`1+1e33a1d3aa1a`), `DECISION_VERSION` `2.3.0`
becomes `2.4.0`. ScoringEngine stays `2.4.20`, the code inventory and the
evidence record format are unchanged. On the frozen sets no verdict, deciding
row or dimension level changes.

## Before

Five claims come from a single bundled-rule match, through the purpose-mismatch
gate: `secret_read`, `key_capture`, `network_send`,
`malicious_behavior_pattern` and `sensitive_common_capability`. Their rules match
a read or a call and never check that data leaves:

| Claim | What the rules behind it match |
|---|---|
| `network_send` | `btoa`, `atob`, `Buffer...toString('base64')`; canvas `getImageData`, `toDataURL`, `toBlob`; and a few real sends |
| `sensitive_common_capability` | any third-party call, `document.cookie`, IndexedDB writes, `credentials: 'include'`, `chrome.identity`, `chrome.cookies` |
| `key_capture` | any `keydown`, `keyup` or `keypress` listener on the document |
| `malicious_behavior_pattern` | a bare `document.cookie` read, a clipboard read, a silent payment pattern |
| `secret_read` | `new FormData(form)`, a form's inputs, a password field's value or listeners on it, a submit handler that fetches |

Each was graded a concern from a code indicator (`high` or `critical` impact, or
a grant on `sensitive_common_capability`), so each asked for review on its own.
On the 59 benign packages that were scanned, one or more of them was a deciding
reason on 50. Five rule messages said data was sent where the pattern matched
only a read or a call.

The case the rules are meant for, a read and a send together, is already its own
claim: `secret_sent_out`, `keystrokes_sent_out` and
`malicious_behavior_confirmed` are violations, established by the gate when the
read and the send are in the same file within a window, or when a named pattern
is located or corroborated.

## Change

1. **Grades.** The five claims are `moderate` impact, with no grant. A code
   indicator alone is a note; a traced flow (`static_flow`, which no analyzer
   produces yet) would be a concern. Their `runtime_observed` grade drops from
   violation to concern for four of them; no analyzer produces that basis today.
2. **A read and a send that are apart stay a concern.** Grading the five as notes
   alone would have turned one documented case into ALLOW: a secret read in one
   file and a real send in another (migration plan §3, case 2). In an extension
   that is the usual shape: a content script reads and the background page
   sends. The gate now also records `secret_with_send` and `keys_with_send` when
   a read or key capture and a real send (not an encoder or a canvas read) are in
   the package and not located together. Two derived claims,
   `secret_read_with_send` and `keystrokes_with_send` (`high`, so a concern from
   a code indicator), read them. The gate's own decision and reasons are
   unchanged.
3. **Unchanged:** the joined claims, every existing gate condition, every Semgrep
   pattern, the rulepacks and the decision rows.
4. **Rule text.** Five rule messages and three descriptions now say what was
   matched and that a send was not checked: `cookie.theft.cookie_exfiltration`,
   `credential.theft.form_serialization`, `c2.exfiltration.base64_encoded_data`,
   `c2.exfiltration.image_steganography` and `banking.mobserver.dynamic_dom_hook`.
   The signal extractor, the gates and other code match words in a message, so
   the new text keeps every word they match (`test_semgrep_message_keywords`
   passes unchanged). Bundled rules sha256:
   `cdb6d9dbadcae76a2b5fa1b51818857456973d5ae9f0dbab0ca13ee7f8269128` becomes
   `af9e1cd0d33664ef4b502c7bfaf0e22eff872ea078e29cbd3c3db6b0762eef43`.
5. **Oversize packages.** A package over the extraction limits (10,000 files or
   the byte limit) is refused as before, and the scan now says "The extension
   package is too large to scan." instead of "could not be downloaded".
6. **Policy file.** The data file is named by version,
   `scoring/policy/policy-1.json`. `policy-0.json` stays unchanged beside it, so
   a record pinned to policy version 0 can still be replayed with it.

## Versions

| Version | Before | After | Why |
|---|---|---|---|
| Policy | `0+3b9d0bd25b09` | `1+1e33a1d3aa1a` | the policy document changed (ADR 0006 §9) |
| `DECISION_VERSION` | `2.3.0` | `2.4.0` | bumped whenever the document changes (ADR 0006 §9); a change that can alter a stored verdict |
| ScoringEngine (`SCORING_VERSION`) | `2.4.20` | `2.4.20` | not a coverage change (ADR 0005 §1.3); a bump would make every stored report read as not current |
| Code inventory | unchanged | unchanged | no change to what is found |

Stored reports decided under `2.3.0` are decided again on read under policy 1,
and the scan statistics count only reports of the current decision version, as
after every earlier bump.

## Verification

Frozen evidence decided again with this code (gates re-run, policy 1) and
compared with what each bundle stored. The benign set's baseline is the two real
passes captured on master `9e59329`; the 96 saved packages are capture `b28b353`.

| Set | Decided | Verdict moves | Deciding row moves | Dimension level moves |
|---|---|---|---|---|
| benign, pass 1 | 59 | 0 | 0 | 0 |
| benign, pass 2 | 59 | 0 | 0 | 0 |
| 96 saved packages | 96 | 0 | 0 | 0 |

Totals stay at 57 NEEDS_REVIEW and 2 ALLOW on the benign set (one package is not
scanned: over the file limit) and 70 NEEDS_REVIEW, 11 ALLOW and 15 BLOCK on the
saved set. The deciding reasons of review packages fall from 439 to 332 (pass 1),
436 to 332 (pass 2) and 426 to 326 (saved set); none of the five claims decides
any package now. The new read-and-send claims decide 19 benign packages in
pass 1 (12 key capture, 7 secret read), 18 in pass 2 and 4 in the saved set.

Every crafted test package keeps its verdict. The six blocked by a joined claim
stay BLOCK on it: the credential and keylogger packages (two captures each) on
`secret_sent_out` or `keystrokes_sent_out`, and the combined and multi-file ones
on `secret_sent_out` and `malicious_behavior_confirmed`. No BLOCK drops anywhere.

A fresh capture of both sets with this code and the real Semgrep (saved store
listings, no network, no model, no lookups) agrees:

| Set | Decided | Verdicts | Verdict or row moves against | Coverage gaps differ |
|---|---|---|---|---|
| benign | 59 | 57 NEEDS_REVIEW, 2 ALLOW | pass 1: 0, pass 2: 0 | 18, 18 |
| 96 saved packages | 96 | 70 NEEDS_REVIEW, 11 ALLOW, 15 BLOCK | `b28b353`: 0 | 16 |

Every bundle records policy `1+1e33a1d3aa1a` and decision version `2.4.0`, and
all 1,162 findings of the five reworded rules carry the new text. The joined
claims fire in the fresh capture exactly as listed above. The coverage gap
differences are Semgrep finishing different files between runs, as in earlier
double scans; none moved a verdict or a deciding row. The two benign packages
whose only data-flow word came from the old observer message still carry the
data-flow signal.

Tests: the full suite passes (2,808, one skipped). New tests cover the five
grades, a read and a send in different files, the gate condition, the earlier
policy file and the oversize message.

## Not changed, and why

- **What the five rules match.** Rewriting them as flow rules is a separate,
  report-only step.
- **Signals built from message words.** `DATAFLOW_TRACE` and the endpoint signal
  are set by words in a finding's rule id or message. That is why the new rule
  text keeps them. Changing it would move rulepack results.
- **Three crafted packages** (cookie theft, a WebSocket channel, a clipboard
  reader) were in review partly because of `malicious_behavior_pattern`. Their
  read and send are not joined by the gate, so after this change they are in
  review because the upload has no store listing (`ENTERPRISE_GOV_BASELINE::R4`),
  undisclosed endpoints (`R6`) and the exposure claim, and not because of their
  code.
