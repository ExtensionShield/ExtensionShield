# Independent architecture and calibration review (2026-12-06)

Read-only. Historical control `eec980a` (#318, ScoringEngine 2.3.0, decision 2.2.2).
Engineering baseline `4fa2837f78a2929ee63639e2df5fe0608ace5d13` (#319, ScoringEngine
2.3.1, decision 2.2.3, code inventory v2). Both were exported with `git archive` and
run from those exports, not from a working tree.

Compared against an earlier draft review and ADR 0005 revision 2 ("rev 2" below),
neither of which was committed. Corrections made after owner review on 2026-12-07
are marked.

## Method and inputs

| Input | Status |
|---|---|
| 96 saved packages (58 store, 38 local test uploads) | Available. Rerun at exact `4fa2837`. |
| 22 inert fixtures (16 from the hotfix, 6 encoding and size) + 2 archive controls | Available. Run at exact `eec980a` and `4fa2837`. |
| Bundled rules (`config/custom_semgrep_rules.yaml`, 37 rules) | Same file as the baseline. |
| Semgrep | 1.182.1, same as the earlier runs. PyPI latest is 1.188.0 (not used). |
| Production database, Railway config, deployed replica count | **Not inspected** (deployments untouched). |
| Listing data, LLM enrichment, ChromeStats | **Not available** in the offline runner. Store packages were scored without listing facts. |
| Labeled benign or malicious cases | **None exist** (ADR 0003 inventory is 0 real). ADR 0004 deferral respected: no malware acquired. |
| Chrome runtime behavior (UTF-16 pages, duplicate ZIP entries) | **Not verified.** |
| Network: provider APIs, VirusTotal, uploads | None made. Only PyPI metadata, GitHub tags and licence files were read. |

Policy controls call `ScoringEngine` and `resolve()` directly with constructed signal
packs. Parser controls are inert ZIPs in the scratch directory. Nothing in the repo
or any deployment was changed.

Evidence files (run outputs and control scripts) were produced outside the
repository and are not committed. No saved package is identified here except the
one whose block is withdrawn.

---

## 0. Findings that change the order of work

**0.1 A live false BLOCK on a real store extension comes only from the test rule.**
Rev 2 states that none of the 27 saved BLOCKs depends on `test.import_scripts`
alone. That is wrong. Package `bkbeeeffjjeopflfhgeknacdieedcoml` (a
browser-protection extension from a major vendor, MV3) has exactly one rule hit, `test.import_scripts`,
on `importScripts("libs/…js", …)` of packaged files. It gets PURPOSE_MISMATCH
BLOCK "Loads and runs code from a remote/external source". With the same code and
the rule removed from the bundled file it is NEEDS_REVIEW 65 (coverage partial).
It is the only package of 96 where the rule fires. Removing the rule is therefore a
production correctness fix, not a cleanup, and it moves to first.

**0.2 Rollback restores invalidated ALLOWs. No rollback is safe before history
exists.** Rev 2 says the version bump makes rollback safe. Controls show the
opposite:

| Stored pack (coverage complete) | `eec980a` engine | `4fa2837` engine |
|---|---|---|
| no coverage version | ALLOW 94 | NEEDS_REVIEW 65 |
| version 1 | ALLOW 94 | NEEDS_REVIEW 65 |
| version 2 | ALLOW 94 | ALLOW 94 |
| version 3 (a future fix) | ALLOW 94 | NEEDS_REVIEW 65 |

`eec980a` ignores the version field, so deploying it again turns every invalidated
ALLOW current. After a future inventory v3 ships, reverting to `4fa2837` makes v2
"complete" ALLOWs current again, including the UTF-16 and oversize cases the fix
exists for. The stored row is never rewritten by replay and a rescan replaces the
single row, so there is no record of which claim was withdrawn. Rule until
append-only history ships: **never deploy a build older than `4fa2837`, and never
revert a coverage-floor bump**; roll back by keeping the required version and
reverting only the detection change (everything then reviews).

**0.3 Rules-and-review is not equivalent to the current policy.** The reported
112/112 agreement is real but uninformative. My rerun reproduces it for a
structural reason: in this cohort every NEEDS_REVIEW already has a gate warning or
incomplete coverage (56 with a triggered gate, 10 coverage-only, 0 decided by a
threshold alone). A direct control shows the gap: complete coverage, no gates and
five WARNING findings gives NEEDS_REVIEW by "Security score 73/100 below
threshold" at `4fa2837`. P1 as written in rev 2 would ALLOW it. 94 grid cases
behave this way (lowest Security score 32, at 20 ERROR findings that match no gate
suffix). P1 stays in shadow and needs an explicit rule for unresolved code
findings before rung 5 can go.

**0.4 Archive handling can hide code (new).** `extract_extension_crx` checks
zip-bomb limits and then extracts every member; it does not reject duplicate or
case-colliding names. Control `dup_entry.zip` (two `bg.js` entries, the first with
an `eval` and a cookie send, the last a `console.log`) scores **98 ALLOW, coverage
complete** at both revisions. Control `case_collision.zip` (`bg.js` and `BG.js`)
gives BLOCK on this macOS filesystem because one overwrote the other; on a
case-sensitive filesystem both files exist and the result should differ (not run).
Which entry Chrome loads is unverified, so the scanner should not guess: these
archives should review. The saved cohort has 0 duplicate names and 0 case
collisions, so the fix causes no flips there.

---

## 1. Coverage and immediate fixes

**How read, decode and size failures reach coverage.** `code_inventory._read_text`
returns `""` when a file is over 20 MB or raises `OSError`, otherwise
`read_text(encoding="utf-8", errors="ignore")`. A JavaScript file is still counted
as a code unit by suffix, so an unreadable script is at least "not analyzed"
(`js_oversize_with_import`: NEEDS_REVIEW 65, not_analyzed). An HTML file that
reads as empty contributes no units, so the page vanishes from the inventory.

| Fixture (inline `eval` in a sandbox page) | `eec980a` | `4fa2837` |
|---|---|---|
| UTF-8 | 98 ALLOW complete | 65 REVIEW partial |
| latin-1, invalid UTF-8 | 98 ALLOW complete | 65 REVIEW partial |
| UTF-16LE BOM, UTF-16BE BOM | 98 ALLOW complete | **98 ALLOW complete** |
| 21 MB page | 98 ALLOW complete | **98 ALLOW complete** |

Confirmed. Exposure in the exact cohort: 0 of 229 HTML files are UTF-16, non-UTF-8
or over 20 MB. Whether Chrome executes a script in a UTF-16 extension page was not
verified; the fix does not depend on it because it only moves toward review.

**Smaller fix than rev 2 proposed.** Rev 2 asks for the HTML encoding-sniffing
order to be implemented. A control shows BeautifulSoup already does it when given
bytes: parsing the UTF-16LE and UTF-16BE fixtures from bytes finds the script
(detected `utf-16le`, `utf-16be`); parsing the `errors="ignore"` text finds none.
So: pass bytes to BeautifulSoup, and record a file as `unreadable` when it is over
the limit or cannot be read.

**How an old ALLOW is presented.** Replay is a read-time projection
(`refresh_governance_decision`, five call sites in `api/main.py` and
`payload_helpers.py`); the engine reviews when `coverage_version` is not exactly
the current version; the report shows "Rescan needed"; statistics skip rows not at
the current scoring version. Correct at `4fa2837`. Two limits: the stored row
keeps ALLOW in its columns (anything reading the table directly sees it; direct
readers were not audited), and the projection lives in code, which is what makes
0.2 possible.

**Local `importScripts`.** Confirmed as rev 2 describes the mechanism
(`test.import_scripts`, INFO, category `test`; `_pm_behavior_suffix` takes the last
dotted segment; `import_scripts` is in `_PM_REMOTE_CODE`). Fixtures
`importscripts_dat`, `importscripts_computed` and `js_with_txt_extension` BLOCK at
both revisions. See 0.1 for the real package.

**Inventoried is not analyzed.** Exact cohort, reproduced: 2,807 code units, 173
analyzed (6.2%). Store packages: 2,721 units, 122 analyzed (4.5%); 3 of 58 have
complete coverage, 41 partial, 8 not analyzed, 4 failed, 2 no code. Every ALLOW in
the cohort (3) is a local test fixture; **0 of 58 store packages reach ALLOW**
(95% upper bound about 5%). Reports should say "N of M code units analyzed",
never imply the package was analyzed.

**Smallest coverage follow-up (inventory v3)** and acceptance: see PR-2 in the plan.

**Can a rollback restore an invalidated verdict before history ships?** Yes, in
both directions described in 0.2. `SCAN_FRESHNESS_CUTOFF` forces rescans on
`/api/scan/trigger` for older scans, but only when someone triggers a scan, so it
does not protect read paths.

## 2. Security, Privacy, Governance and verdict authority

**What each input proves, how it treats missing evidence, and reuse.**

| Input | Proves | Missing evidence | Reused by |
|---|---|---|---|
| SAST factor (.30) | A bundled rule matched analyzed bytes | No findings scores as clean; only the coverage cap protects it | CRITICAL_SAST, PURPOSE_MISMATCH, SENSITIVE_EXFIL |
| Obfuscation (.15), Manifest (.10) | Local observation | Clean when not computed | — |
| ChromeStats (.10), Webstore (.10), Maintenance (.10) | Listing or vendor facts, not package behavior | Treated as neutral or safe when absent | Rulepack R11 |
| PermissionsBaseline, PermissionCombos (.25 each) | Declared capability | n/a | SENSITIVE_EXFIL, TOS_VIOLATION, rulepacks |
| NetworkExfil (.35), CaptureSignals (.15) | Pattern match in analyzed code | Clean when code not analyzed | SENSITIVE_EXFIL |
| ToSViolations (.50), Consistency (.30), DisclosureAlignment (.20) | Keyword and declared-versus-requested heuristics | Unknown disclosure counted as absent | TOS_VIOLATION, baseline governance |
| CRITICAL_SAST (BLOCK) | Named critical rule matched | Silent | — |
| PURPOSE_MISMATCH (BLOCK or WARN) | Rule-id suffix class plus stated purpose | Silent | — |
| TOS_VIOLATION | Restricted permission or protected-service pattern | Silent | Governance factor |
| SENSITIVE_EXFIL (WARN) | Sensitive permission plus network capability | **Counts "no privacy policy" when the listing was never fetched** | Privacy factors |

Primary evidence for the last row: all 65 SENSITIVE_EXFIL warnings in the rerun
cite "No privacy policy provided", and the runner fetched no listing for any
package. For local uploads this is how production behaves too (there is no
listing). So one permission set is counted in a Privacy factor, a Governance
factor, a gate and a rulepack, and unknown disclosure is read as a negative.

**Verdict authority on the exact cohort (96):** BLOCK 27 (21 hard gate, 6 baseline
governance), NEEDS_REVIEW 66, ALLOW 3. No BLOCK comes from a score below 30. No
verdict comes from low confidence (minimum 0.635; rung needs below 0.5). Both
rungs are reachable by calling `resolve()` directly, so they are live code that
this cohort does not exercise.

**Organization overrides.** No caller passes `org_policy` to `resolve()`; the
rungs are unwired. Called directly, an organization allow overrides a hard-gate
BLOCK and a coverage review. Before it is wired it needs its own display label and
audit record; statistics already exclude organization-authority rows.

**Policy comparison.**

| | P0 current weighted | P1 rules-and-review | P2 revised posture index |
|---|---|---|---|
| Status | Shipping | Simulated from P0 outputs only | Not implemented |
| Cohort agreement with P0 | — | 96/96 and fixtures, by construction (0.3) | Unverified |
| Known divergence | — | Threshold-only reviews become ALLOW | Unknown |
| Missing evidence | Read as safe, bounded by coverage cap | Explicit only if each rule states it | Must leave the denominator |
| Calibration needed | Weights, caps, thresholds | Rule precision | Weights and bands |

**What would justify promoting P1 from shadow mode.** (a) Both policies computed
in `resolve()` on every scan and stored, with P0 authoritative. (b) An explicit
rule replaces rung 5, for example "analyzed code has unresolved WARNING or ERROR
findings", with its own before/after record. (c) On the labeled set and its
holdout (ADR 0003 §6 minimum), zero NEEDS_REVIEW or BLOCK to ALLOW flips that a
reviewer has not accepted, and benign to BLOCK no higher than P0. (d) Every flip
lists its driver (ADR 0003 §7). (e) A `DECISION_VERSION` bump. `resolve()` stays
the single authority; I found no reason to change that.

## 3. OSS and external providers

No trial was run, so incremental findings, false positives and latency are
**unmeasured** for every tool. What was verified:

| Item | Pin | Licence (engine / rules or data) | Verified how | Fit |
|---|---|---|---|---|
| Retire.js 6.1.2 | `02cd356` | Apache-2.0 / same repo | Tag by two methods; LICENSE.md read | Needs a Node runtime; the API image is Python. Rev 2 omitted this. |
| WABT 1.0.42 | `ff0ef7e` | Apache-2.0 | Tag by two methods | PyPI `wabt` is 0.1.2 with one wheel (2025-02); use the binary or wasm-tools. |
| wasm-tools 1.264.0 | `9929c14` | Apache-2.0 WITH LLVM-exception | One method | Applies to 23 `.wasm` files in 8 packages. |
| YARA-X 1.25.0 | `ae2d365` | BSD-3-Clause / own rules only | Tag by two methods; PyPI 1.25.0, 11 wheels | Good. Third-party rule sets are separate licences (below). |
| tree-sitter 0.27 + tree-sitter-javascript 0.25.0 | `3fb7be4`, `44c892e` | MIT | JS grammar by two methods; core by one | Good; pure wheels. |
| addons-linter 10.17.0 | `8e69e51` | MPL-2.0; deps MIT/BSD/ISC/Apache/MPL/CC0 | Tag by two methods | Node runtime; Firefox rules, transfer to MV3 unmeasured. |
| OSV-Scanner 2.7.1 | `02f96a4` | Apache-2.0 | One method | No value today: 0 lockfiles or `package.json` in 96 packages. |
| CoCo | — | **No licence file** | Repo exists at `Suuuuuzy/CoCo` | Rev 2 said not found; that was a wrong repo name. Unusable without a licence. |
| ExtPrivA | — | — | Search only | No code located. **Unverified absence.** |
| Rule and data sets | — | signature-base DRL 1.1; YARA-Forge GPL-3.0; Ghostery TrackerDB, DuckDuckGo Tracker Radar, Disconnect CC BY-NC-SA 4.0; WhoTracks.me CC BY 4.0 | Licence files read earlier | Non-commercial sets are out; WhoTracks.me is usable with attribution. |
| Semgrep | bundled 1.182.1 | LGPL-2.1-or-later / own rules | `--scan-unknown-extensions` present in 1.182.1 help | The flag applies only to targets passed explicitly. |

Engines, bundled rules, datasets and dependencies are separate decisions; only
"engine with our own rules" is cleared above. Ranking by expected value on this
cohort: feeding discovered scripts to the existing Semgrep (2,634 units unanalyzed)
far outweighs any new engine; then Retire.js (to replace name-based skipping);
then wasm listing (8 packages); OSV last.

**Provider rules (report-only first).**

- *Exact subject:* a signal counts only when its SHA-256 equals a hash we computed
  from the scanned bytes. Rev 2 also accepts "same extension id and version"; I
  disagree, because a version string does not identify bytes. That match is
  context only.
- *Freshness:* `observed_at` within a per-type `max_age`, measured against the
  scan's `as_of`.
- *Upstream independence:* each signal records its upstream source. Two providers
  that republish one upstream feed count once. Rev 2 requires a "second
  independent match" without defining independence.
- *What can raise review:* an exact-hash, fresh, direct malicious classification;
  or a store removal for malware tied to the exact release. One provider never
  blocks alone.
- *ADR 0002 §5:* the exception lets ALLOW rest on static analysis with a scope
  note. A provider is never required for ALLOW and never grants one; errors, no
  match and not attempted leave the local verdict unchanged. §5 ends when a hash
  provider has run in shadow mode or a labeled set signs off the static-only
  ALLOW, with review by 2027-03-31. Shadow mode satisfies the first condition
  without giving the provider authority.

## 4. Identity, replay and migration

- The CRX SHA-256 is computed and not stored; `scan_results.extension_id` is
  UNIQUE with replace or upsert; no ZIP or file hashes, parent links or typed
  outcomes are stored. Agree with rev 2.
- **Ships with the coverage fix:** only the coverage record (unreadable files,
  archive anomalies, inventory v3). No identity.
- **Needs the history migration:** subject hashes with verified parent links,
  typed lookup outcomes, deduplication by payload hash, append-only scans, and a
  current-report pointer.
- **Deterministic replay:** the full rerun of 96 packages matched the earlier run
  on every verdict and score (0 differences), and the same 4 packages failed with
  Semgrep scan errors. Extraction is not deterministic across filesystems
  (`case_collision`), which history must record or reject.
- **Concurrent rescans:** deduplication is an in-process status map and the write
  is last-write-wins with no ordering key. `scripts/start_api.sh` starts one
  uvicorn process with no `--workers`, so one instance is safe; the deployed
  replica count is unverified. The migration needs a compare-and-set on the
  current pointer keyed by scan start time and analyzer build, so a slow older
  scan cannot replace a newer report. A failed rescan already keeps the prior good
  row.
- **Rollback and coverage eligibility:** each scan must store the inventory
  version it required, and the required floor must live in data, not only in code,
  so an older build cannot treat a withdrawn claim as current (0.2).

## 5. Calibration and rollout

Three cohorts, kept apart: synthetic regression (24 fixtures here; proves
behavior only), historical replay (stored scans; measures drift and flips), and
independently labeled accuracy (does not exist).

| Metric | Value on the exact cohort | Note |
|---|---|---|
| Malicious to ALLOW | **Not measurable** | 0 labeled malicious; ADR 0004 defers acquisition |
| Benign to BLOCK | **Not measurable as a rate**; 1 BLOCK proven wrong by cause (0.1) | No labels |
| Review burden | 66/96; store 45/58 (78%) | |
| BLOCK | 27/96; store 13/58 (22%) | High for unlabeled store packages; needs hand review |
| ALLOW | 3/96; store 0/58 | 95% upper bound about 5% |
| Coverage complete | 26/96; store 3/58 | |
| Verdict flips `eec980a` to `4fa2837` | Fixtures: 6 ALLOW to REVIEW, 0 other | Saved set at `eec980a` not rerun in this pass (**unverified here**) |
| Latency | 282 s total, median 0.7 s, max 43.3 s | Offline, one Mac, no listing or LLM; not production latency |
| Cost | Not measured | |

**What justifies each change.**

| Change | Evidence required | Gate |
|---|---|---|
| Remove test rule | Fixture and cohort before/after; one listed flip | ADR 0003 §7 report; decision version bump |
| Inventory v3 | Fixture before/after; zero cohort flips; replay of stored ALLOWs | ADR 0003 §7 report; version bumps |
| Scan discovered scripts | Full verdict diff; hand review of every new BLOCK | ADR 0003 §7 |
| P1 authoritative | Section 2 criteria | ADR 0003 §6 corpus (15/15/10/10 real; now 0) |
| Any weight, threshold or cap change | Labeled set and holdout by time and family | ADR 0003 §8 (PR-4 blocked) |
| Reputation modifier | Its own design ADR | ADR 0003 §8 (PR-5 blocked) |
| Malicious class metrics | Counsel and security sign-off | ADR 0004 |

---

## Agree / disagree / unverified against rev 2

| # | Rev 2 claim | Verdict | Source |
|---|---|---|---|
| 1 | UTF-16 and 21 MB HTML with inline `eval` get 98 ALLOW, coverage complete, at both revisions | **Agree** | fixture runs |
| 2 | latin-1 and invalid UTF-8 review at `4fa2837` | **Agree** | same |
| 3 | 2,807 units, 173 analyzed; 26/45/19/4/2 coverage states | **Agree** (exact) | rerun of the 96 |
| 4 | 640 unresolved references in the cohort | **Agree** (exact) | same |
| 5 | 18 packages partial only because discovered scripts are not scanned | **Unverified** | Not recomputed in this pass |
| 6 | 27 BLOCK = 21 hard gate + 6 baseline | **Agree** | same |
| 7 | No saved BLOCK depends on the test rule alone | **Disagree** | run without the rule |
| 8 | Removing the test rule leaves all 27 BLOCKs unchanged | **Disagree** (26 unchanged, 1 flips) | same |
| 9 | P1 reproduces all 112 verdicts | **Agree, but overstated** | True by construction; 0 threshold-only cases in cohort |
| 10 | "No verdict depended on the score alone", so rung 5 can be removed | **Disagree** | policy control |
| 11 | The version bump makes rollback safe | **Disagree** | rollback control |
| 12 | Implement the HTML sniffing order | **Agree on outcome, simpler fix** | bs4 on bytes detects UTF-16 |
| 13 | CRX hash dropped; rescans overwrite; replay is read-time | **Agree** | `api/database.py`, `payload_helpers.py` |
| 14 | Replay never upgrades historical coverage | **Agree at `4fa2837`**, false after a code rollback | 0.2 |
| 15 | Release pins | **Agree** | 5 pins by two methods; the rest by one |
| 16 | Licences as listed | **Agree** | Licence files read |
| 17 | Retire.js and addons-linter fit | **Overstated** | Node runtime not addressed |
| 18 | CoCo repo not found | **Disagree** | Exists, no licence |
| 19 | ExtPrivA has no public code | **Unverified** | Search only |
| 20 | Subject match may use id plus version | **Disagree** | Section 3 |
| 21 | "Second independent match" for provider BLOCK | **Incomplete** | Independence undefined |
| 22 | SENSITIVE_EXFIL reads unknown disclosure as absent | **Agree** | 65 of 65 warnings |
| 23 | Organization overrides exist in precedence | **Missed:** unwired, and allow overrides a hard gate | `resolve()` callers |
| 24 | Archive duplicate or case-colliding names | **Missed** | archive controls |
| 25 | Concurrency of rescans | **Missed** (last-write-wins, in-process dedupe) | `api/main.py`, `start_api.sh` |
| 26 | Rollback criteria: revert on error or latency thresholds | **Disagree as written** | Revert must keep the coverage floor |
| 27 | Latency and false-positive comparisons for OSS | **Unverified** | No trial run by either review |
| 28 | Saved-set verdicts at `eec980a` | **Unverified here** | Only fixtures rerun at `eec980a` |
| 29 | Chrome executes the affected UTF-16 pages | **Unverified** | Not testable here |

## First three PRs

**PR-1 Stop the test rule from blocking.** Delete `test.import_scripts` from the
bundled rules and take `import_scripts` out of the remote-code class. *Correction
(2026-12-07):* replay reuses saved gate results unless the saved signal pack
rebuilds, so a saved report is corrected on read only when that pack proves the
retired rule was the sole cause; otherwise it stays BLOCK until rescanned. Bump
`DECISION_VERSION`. Result: [test-rule removal record](2026-12-test-rule-removal-diff.md).
- *Acceptance:* `bkbeeeffjjeopflfhgeknacdieedcoml` goes BLOCK to NEEDS_REVIEW 65
  and is the only flip in the 96; the other 26 BLOCKs keep verdict, authority and
  gates; fixtures `importscripts_dat`, `importscripts_computed`,
  `js_with_txt_extension` go BLOCK to REVIEW; `critical_eval` still BLOCKs; a real
  remote `importScripts("https://…")` fixture still BLOCKs through a non-test
  rule (add one if none exists); rule count 37 to 36 and the methodology page
  matches; before/after report attached.
- *Rollback:* plain revert is safe. It restores a false BLOCK, never an ALLOW.

**PR-2 Coverage inventory v3 (fail closed).** Parse HTML from bytes; record files
over the size limit or unreadable as `unreadable`; record duplicate and
case-colliding archive member names; any of these makes coverage partial. Bump
inventory to 3, ScoringEngine to 2.3.2, decision version again.
- *Acceptance:* `html_utf16_inline`, `html_utf16be_inline`, `html_oversize_inline`
  and `dup_entry` go 98 ALLOW to 65 NEEDS_REVIEW with a reason naming the file;
  `case_collision` reviews on macOS and Linux; `complete_clean`,
  `json_script_only`, `static_html_page` and a UTF-16 page without script stay 98
  ALLOW; zero verdict flips on the 96 (0 affected files verified); a stored
  inventory-v2 ALLOW replays as "Rescan needed"; a test proves a v3 record under
  the v2 engine reviews.
- *Rollback:* never revert the version floor. Ship the floor bump and the
  detection change as two commits; the rollback build is the tree after the
  first. *Correction (2026-12-07):* that exact build must pass an acceptance test
  showing it can neither revive a withdrawn ALLOW nor stamp complete v3 coverage
  while the v3 checks are absent. Do not deploy any build older than `4fa2837`.
  Triggers: scan error rate up more than 2 points over the prior 7 days, p95 scan
  time up more than 25%, or any flip outside the merge record.

**PR-3 Artifact identity and append-only scan history.** New tables for subjects
(CRX, embedded ZIP, files; SHA-256, size, verified parent links) and scans
(analyzer build, rule-set hash, inventory version required, policy versions,
`as_of`). `scan_results` becomes the current pointer, updated by compare-and-set.
No scoring change.
- *Acceptance:* a rescan adds a scan and keeps the previous one; two concurrent
  rescans cannot leave the older one current (test with reversed completion
  order); a failed rescan leaves the pointer alone; CRX scans without a hash fail
  a test; a withdrawn coverage claim stays withdrawn when an older engine reads it
  (the 0.2 control passes); `scan_results` reads are unchanged; zero score or
  verdict change on fixtures and the 96.
- *Rollback:* stop writing the new tables behind a flag and keep reading
  `scan_results`; no rows are deleted and the migration is additive.

After these: scan discovered scripts (largest coverage gain, changes verdicts),
P1 in shadow mode, then report-only trials and providers.
