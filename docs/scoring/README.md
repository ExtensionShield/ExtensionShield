# History of the decision engine

How ExtensionShield came to decide the way it does. Each change links to its code, its reason and its record.

New here? Read [how a verdict is reached](../../src/README.md#how-a-verdict-is-reached) first.

## How to trace a verdict

1. Every new scan saves an [evidence record](evidence-record-v1.md) with its decision version and policy version.
2. Find that decision version in the table below.
3. Open its pull request for the code and tests, and its record for what changed.
4. Work out the verdict again with [the verifier](verifier.md).

## Decision versions

Newest first. The version is [`DECISION_VERSION`](../../src/extension_shield/governance/decision_refresh.py). The policy is the set of grades in [`decision_table.py`](../../src/extension_shield/scoring/decision_table.py).

| Version | Policy | What changed | Merged | Change | Read more |
| --- | --- | --- | --- | --- | --- |
| 2.16.0 | 3 | The value of a password field passed to a request gives Needs review | 2027-01-01 | [#507](https://github.com/ExtensionShield/ExtensionShield/pull/507) | [Record](2027-01-password-value-diff.md) |
| 2.15.0 | 3 | Two critical rules count for Security with one script too | 2026-12-31 | [#498](https://github.com/ExtensionShield/ExtensionShield/pull/498) | [Record](2026-12-one-script-diff.md) |
| 2.14.0 | 3 | A payment address gives Needs review | 2026-12-31 | [#497](https://github.com/ExtensionShield/ExtensionShield/pull/497) | [Record](2026-12-payment-address-diff.md) |
| 2.13.0 | 3 | A list of servers gives Needs review | 2026-12-31 | [#495](https://github.com/ExtensionShield/ExtensionShield/pull/495) | [Record](2026-12-server-list-diff.md) |
| 2.12.0 | 3 | A loop that tries servers in turn gives Needs review | 2026-12-31 | [#493](https://github.com/ExtensionShield/ExtensionShield/pull/493) | [Record](2026-12-server-loop-diff.md) |
| 2.11.0 | 3 | A request with an address and a user id gives Needs review | 2026-12-31 | [#491](https://github.com/ExtensionShield/ExtensionShield/pull/491) | [Record](2026-12-address-request-diff.md) |
| 2.10.0 | 3 | A request close to typed keys counts as a send | 2026-12-29 | [#483](https://github.com/ExtensionShield/ExtensionShield/pull/483) | [Record](2026-12-requests-near-typed-keys-diff.md) |
| 2.9.0 | 3 | The count of read scripts comes from both runs | 2026-12-28 | [#478](https://github.com/ExtensionShield/ExtensionShield/pull/478) | [Record](2026-12-flow-rules-diff.md) |
| 2.8.0 | 3 | A new rule on trial follows a typed password into a request | 2026-12-27 | [#470](https://github.com/ExtensionShield/ExtensionShield/pull/470) | [Record](2026-12-flow-rules-diff.md), [ADR 0008](../adr/0008-rules-standard.md) |
| 2.7.0 | 3 | Rules removed or merged, and a register and two tests for every rule | 2026-12-26 | [#464](https://github.com/ExtensionShield/ExtensionShield/pull/464) | [Register](../rules/register.yaml), [ADR 0008](../adr/0008-rules-standard.md) |
| 2.6.0 | 3 | Traced data flows count, and findings based on code say so | 2026-12-23 | [#461](https://github.com/ExtensionShield/ExtensionShield/pull/461) | [Record](2026-12-code-basis-counted-flows-diff.md) |
| 2.5.0 | 2 | Data flows are traced and recorded, without changing a verdict | 2026-12-18 | [#445](https://github.com/ExtensionShield/ExtensionShield/pull/445) | [Record](2026-12-flow-rules-diff.md) |
| 2.4.0 | 1 | A code pattern on its own is a note. Merged together with 2.5.0 | 2026-12-18 | [#445](https://github.com/ExtensionShield/ExtensionShield/pull/445) | [Record](2026-12-code-claims-graded-diff.md) |
| **2.3.0** | 0 | **The decision table replaces the score** | 2026-12-09 | [#362](https://github.com/ExtensionShield/ExtensionShield/pull/362) | [ADR 0006](../adr/0006-evidence-graded-decision-table.md), [migration plan](decision-table-migration.md) |
| 2.2.7 | None | An outside rating no longer decides a verdict | 2026-12-09 | [#361](https://github.com/ExtensionShield/ExtensionShield/pull/361) | [Migration plan](decision-table-migration.md) |
| 2.2.6 | None | Allowed needs the newest check of which code was read | 2026-12-09 | [#360](https://github.com/ExtensionShield/ExtensionShield/pull/360) | [Migration plan](decision-table-migration.md) |
| 2.2.5 | None | More kinds of code are found before Allowed is possible | 2026-12-07 | [#321](https://github.com/ExtensionShield/ExtensionShield/pull/321) | [Record](2026-12-inventory-v3-diff.md) |
| 2.2.4 | None | A test rule no longer blocks | 2026-12-07 | [#320](https://github.com/ExtensionShield/ExtensionShield/pull/320) | [Record](2026-12-test-rule-removal-diff.md) |
| 2.2.3 | None | Code inside pages counts as code that must be read | 2026-12-06 | [#319](https://github.com/ExtensionShield/ExtensionShield/pull/319) | [Record](2026-12-allow-coverage-diff.md) |
| 2.2.2 | None | Allowed needs all the code to be read | 2026-12-06 | [#318](https://github.com/ExtensionShield/ExtensionShield/pull/318) | [Record](2026-12-allow-coverage-diff.md) |
| 2.2.1 | None | VirusTotal removed from scans and reports | 2026-12-06 | [#317](https://github.com/ExtensionShield/ExtensionShield/pull/317) | [Record](2026-12-allow-coverage-diff.md), [ADR 0002](../adr/0002-scoring-layer-ownership.md) |
| 2.2.0 | None | VirusTotal removed from decisions | 2026-12-05 | [#313](https://github.com/ExtensionShield/ExtensionShield/pull/313) | [Record](2026-12-allow-coverage-diff.md) |
| 2.1.2 | None | Saved reports are decided again correctly | 2026-12-05 | [#310](https://github.com/ExtensionShield/ExtensionShield/pull/310) | No separate record |
| 2.1.1 | None | One place decides, kept apart from the rest | 2026-12-01 | [#307](https://github.com/ExtensionShield/ExtensionShield/pull/307) | [ADR 0001](../adr/0001-scoring-governance-decision-authority.md) |
| 2.1.0 | None | Reports say what evidence they have, and what is missing | 2026-07-09 | [#266](https://github.com/ExtensionShield/ExtensionShield/pull/266) | No separate record |
| 1.0.0 | None | First version with a number | 2026-07-08 | [#257](https://github.com/ExtensionShield/ExtensionShield/pull/257) | No separate record |

Before 2.3.0 a weighted score decided, so there was no policy version.

## Changes to how a scan runs

What a scan reads, checks or saves. The decision version stayed the same.

| Merged | What changed | Change | Read more |
| --- | --- | --- | --- |
| 2026-12-31 | A data-flow rule on trial can say which scripts it needs, and is then run only on those, in a Semgrep call of its own. The rule for a password says it: scripts that hold a word for a password and the names that its patterns read | [#506](https://github.com/ExtensionShield/ExtensionShield/pull/506) | No separate record |
| 2026-12-31 | Data-flow rules on trial get a Semgrep run of their own, which is off unless the settings turn it on. Three rules on trial: a password, the keys a person presses or the values of a form, passed to a request or into the page address | [#503](https://github.com/ExtensionShield/ExtensionShield/pull/503) | No separate record |
| 2026-12-31 | A scan records what the privacy section of the store page says | [#501](https://github.com/ExtensionShield/ExtensionShield/pull/501) | No separate record |
| 2026-12-31 | A scan records how far the data-flow rules read each script, and their patterns come from one table | [#500](https://github.com/ExtensionShield/ExtensionShield/pull/500) | [Table](../rules/reads_and_sends.yaml) |
| 2026-12-31 | The sentences of four code rules say only what a match shows | [#499](https://github.com/ExtensionShield/ExtensionShield/pull/499) | No separate record |
| 2026-12-31 | Five code rules name the ATT&CK techniques that fit them | [#489](https://github.com/ExtensionShield/ExtensionShield/pull/489) | No separate record |
| 2026-12-30 | A file that a rule ran out of time on is read a second time | [#487](https://github.com/ExtensionShield/ExtensionShield/pull/487) | [Record](2026-12-second-try-diff.md) |
| 2026-12-29 | A scan reads at most as many files at once as it has cores | [#482](https://github.com/ExtensionShield/ExtensionShield/pull/482) | [Record](2026-12-semgrep-jobs-diff.md) |
| 2026-12-29 | The modules of a bundle count as separate files | [#481](https://github.com/ExtensionShield/ExtensionShield/pull/481) | [Record](2026-12-bundle-modules-diff.md) |
| 2026-12-29 | The data-flow rules read every script | [#480](https://github.com/ExtensionShield/ExtensionShield/pull/480) | [Record](2026-12-flow-rules-diff.md) |
| 2026-12-29 | A call to an address on another host is noted | [#479](https://github.com/ExtensionShield/ExtensionShield/pull/479) | [Register](../rules/register.yaml) |
| 2026-12-28 | Where a call goes is read from its address | [#477](https://github.com/ExtensionShield/ExtensionShield/pull/477) | No separate record |
| 2026-12-28 | Every file name in a package is treated as plain data | [#476](https://github.com/ExtensionShield/ExtensionShield/pull/476) | No separate record |
| 2026-12-28 | One fixed argument is added to every Semgrep run | [#475](https://github.com/ExtensionShield/ExtensionShield/pull/475) | No separate record |
| 2026-12-28 | Only real redirects are noted, and fixpoint timeouts are recorded | [#474](https://github.com/ExtensionShield/ExtensionShield/pull/474) | No separate record |
| 2026-12-28 | Request rules, changed browser settings and rule timeouts are noted | [#472](https://github.com/ExtensionShield/ExtensionShield/pull/472) | [Register](../rules/register.yaml) |
| 2026-12-27 | LangGraph is removed | [#471](https://github.com/ExtensionShield/ExtensionShield/pull/471) | [ADR 0007](../adr/0007-typed-pipeline-and-scan-isolation.md) |
| 2026-12-26 | Rules cite the sources we opened, and code rules name their origin | [#466](https://github.com/ExtensionShield/ExtensionShield/pull/466) | [ADR 0008](../adr/0008-rules-standard.md) |
| 2026-12-22 | Scans get ready to move to the typed steps | [#459](https://github.com/ExtensionShield/ExtensionShield/pull/459) | [Rollout](scan-isolation-rollout.md) |
| 2026-12-21 | Worker launcher, profile and self-test | [#456](https://github.com/ExtensionShield/ExtensionShield/pull/456) | [Record](2026-12-worker-selftest.md) |
| 2026-12-20 | Compare mode checks the typed path's own record | [#452](https://github.com/ExtensionShield/ExtensionShield/pull/452) | [Record](2026-12-compare-mode-evidence.md) |
| 2026-12-20 | Entropy library paths are read inside the package | [#451](https://github.com/ExtensionShield/ExtensionShield/pull/451) | [Record](2026-12-entropy-package-paths-diff.md) |
| 2026-12-20 | The store listing is read before the decision | [#450](https://github.com/ExtensionShield/ExtensionShield/pull/450) | [Record](2026-12-listing-lookup-diff.md) |
| 2026-12-20 | The typed pipeline beside the workflow | [#449](https://github.com/ExtensionShield/ExtensionShield/pull/449) | [Record](2026-12-typed-pipeline-compare.md) |
| 2026-12-20 | The independent verifier | [#448](https://github.com/ExtensionShield/ExtensionShield/pull/448) | [Record](2026-12-independent-verifier-diff.md) |
| 2026-12-20 | ADR 0007 and its rollout plan | [#447](https://github.com/ExtensionShield/ExtensionShield/pull/447) | [Record](2026-12-scan-isolation-adr-diff.md) |
| 2026-12-17 | Stable rule ids and evidence text in the evidence record | [#444](https://github.com/ExtensionShield/ExtensionShield/pull/444) | [Record](2026-12-evidence-stable-ids-diff.md) |
| 2026-12-17 | An evidence record is written beside each scan's bundle | [#443](https://github.com/ExtensionShield/ExtensionShield/pull/443) | [Record](2026-12-evidence-record-diff.md) |
| 2026-12-17 | Semgrep is started with a fixed environment | [#442](https://github.com/ExtensionShield/ExtensionShield/pull/442) | [Record](2026-12-semgrep-environment-diff.md) |
| 2026-12-17 | The package's bytes are hashed at intake | [#441](https://github.com/ExtensionShield/ExtensionShield/pull/441) | [Record](2026-12-intake-hash-diff.md) |
| 2026-12-17 | One record for each analyzer's run | [#440](https://github.com/ExtensionShield/ExtensionShield/pull/440) | [Record](2026-12-analyzer-run-records-diff.md) |
| 2026-12-17 | A model is asked only after the decision | [#439](https://github.com/ExtensionShield/ExtensionShield/pull/439) | [Record](2026-12-narration-after-decision-diff.md) |
| 2026-12-12 | The last parts of the score are cleaned up | [#398](https://github.com/ExtensionShield/ExtensionShield/pull/398) | [Migration plan](decision-table-migration.md) |
| 2026-12-12 | The scoring engine and its weights are removed | [#396](https://github.com/ExtensionShield/ExtensionShield/pull/396) | [Migration plan](decision-table-migration.md) |
| 2026-12-10 | The API gives verdicts from the table only | [#383](https://github.com/ExtensionShield/ExtensionShield/pull/383) | [Notice](api-score-fields-migration.md) |
| 2026-12-07 | Artifact identity and scan history | [#322](https://github.com/ExtensionShield/ExtensionShield/pull/322) | [Record](2026-12-scan-history.md) |

<details>
<summary><b>Changes to the old score, before 2.3.0</b></summary>

The score is gone, but some of these checks are still in use.

| Merged | Record | Change |
| --- | --- | --- |
| 2026-12-08 | [A script path built in the source is read where the text fixes it](2026-12-computed-paths-diff.md) | [#352](https://github.com/ExtensionShield/ExtensionShield/pull/352) |
| 2026-12-07 | [A name for a file the package does not contain is not missing code](2026-12-absent-file-references-diff.md) | [#348](https://github.com/ExtensionShield/ExtensionShield/pull/348) |
| 2026-12-07 | [The scan reads every packaged script](2026-12-sast-read-all-scripts-diff.md) | [#347](https://github.com/ExtensionShield/ExtensionShield/pull/347) |
| 2026-12-07 | [Each SAST rule counts once in the score](2026-12-sast-rule-once-diff.md) | [#346](https://github.com/ExtensionShield/ExtensionShield/pull/346) |
| 2026-12-07 | [An encoder is not a send, and a beacon needs a network call](2026-12-not-a-send-diff.md) | [#345](https://github.com/ExtensionShield/ExtensionShield/pull/345) |
| 2026-12-07 | [A clipboard read alone no longer blocks](2026-12-clipboard-read-gate-diff.md) | [#344](https://github.com/ExtensionShield/ExtensionShield/pull/344) |
| 2026-12-07 | [A read and a send pair up only when close together](2026-12-read-send-proximity-diff.md) | [#343](https://github.com/ExtensionShield/ExtensionShield/pull/343) |
| 2026-12-07 | [Two Semgrep rules rewritten so they finish on large files](2026-12-slow-sast-rules-diff.md) | [#342](https://github.com/ExtensionShield/ExtensionShield/pull/342) |
| 2026-12-07 | [A Semgrep warning about one file no longer fails the scan](2026-12-sast-per-file-warnings-diff.md) | [#341](https://github.com/ExtensionShield/ExtensionShield/pull/341) |
| 2026-12-07 | [A read and a send pair up only in the same file](2026-12-read-send-pairing-diff.md) | [#340](https://github.com/ExtensionShield/ExtensionShield/pull/340) |
| 2026-12-07 | [HIGH findings block by rule, not by words](2026-12-sast-keyword-gate-diff.md) | [#339](https://github.com/ExtensionShield/ExtensionShield/pull/339) |
| 2026-12-07 | [The remote-script rule needs a visibly remote address](2026-12-remote-script-rule-diff.md) | [#338](https://github.com/ExtensionShield/ExtensionShield/pull/338) |
| 2026-12-07 | [b2clogin.com is no longer a protected service](2026-12-b2clogin-removal-diff.md) | [#337](https://github.com/ExtensionShield/ExtensionShield/pull/337) |
| 2026-12-07 | [Missing signals leave the score](2026-12-missing-signals-diff.md) | [#336](https://github.com/ExtensionShield/ExtensionShield/pull/336) |
| 2026-12-07 | [Protected-service domains matched as hosts](2026-12-protected-domain-matching-diff.md) | [#335](https://github.com/ExtensionShield/ExtensionShield/pull/335) |
| 2026-12-07 | [ChromeStats: supported fields only, tied to the scanned version](2026-12-chromestats-fields-diff.md) | [#334](https://github.com/ExtensionShield/ExtensionShield/pull/334) |
| 2026-12-07 | [Archives inside a package are unaccounted code](2026-12-nested-archives-diff.md) | [#333](https://github.com/ExtensionShield/ExtensionShield/pull/333) |
| 2026-12-07 | [Install count no longer discounts obfuscation](2026-12-obfuscation-popularity-diff.md) | [#331](https://github.com/ExtensionShield/ExtensionShield/pull/331) |
| 2026-12-07 | [Known domains matched by host](2026-12-network-domain-matching-diff.md) | [#330](https://github.com/ExtensionShield/ExtensionShield/pull/330) |
| 2026-12-07 | [activeTab no longer counted as capture](2026-12-activetab-capture-diff.md) | [#329](https://github.com/ExtensionShield/ExtensionShield/pull/329) |
| 2026-12-07 | [Update age no longer counted twice](2026-12-consistency-context-diff.md) | [#329](https://github.com/ExtensionShield/ExtensionShield/pull/329) |
| 2026-12-07 | [Privacy policy: unknown is no longer missing](2026-12-privacy-policy-unknown-diff.md) | [#329](https://github.com/ExtensionShield/ExtensionShield/pull/329) |
| 2026-12-07 | [MV3 missing-CSP penalty removed](2026-12-mv3-csp-diff.md) | [#324](https://github.com/ExtensionShield/ExtensionShield/pull/324) |

</details>

## Guides and plans

| Document | What it covers |
| --- | --- |
| [The evidence record, version 1](evidence-record-v1.md) | What a scan saves |
| [The independent verifier](verifier.md) | How to check a verdict without the scanner |
| [Decision-table migration plan](decision-table-migration.md) | How the score was replaced, step by step |
| [Scan isolation and typed pipeline: rollout](scan-isolation-rollout.md) | How scans moved to fixed steps, and what is planned |
| [Phase 5 handoff](phase-5-handoff.md) | Handover before the decision table went live |
| [Phase 6 proposal: a report led by the verdict and the three assessments](phase-6-report-lead.md) | Why a report opens with the verdict |
| [Notice: numeric score fields are deprecated](api-score-fields-migration.md) | What replaced the score in the API |
| [Independent architecture and calibration review (2026-12-06)](2026-12-independent-review.md) | The review that led to the change |
| [Practice decision models](2026-12-practice-models.md) | The table run in practice before it decided anything |

**Test extensions**

| Document | What it covers |
| --- | --- |
| [Scoring calibration corpus + before/after harness](corpus.md) | How the test extensions are chosen and compared |
| [Scoring corpus inventory & labeling guide](corpus_inventory.md) | What was collected, and how to label it |
| [Calibration corpus — first source selection & acquisition plan](corpus_sourcing_plan.md) | Where test extensions come from |
| [Local-pool labelability & candidate review](local_pool_labelability_review.md) | Which of them can be labeled |
| [Malicious calibration-class source — decision](malicious_source_decision.md) | Why no harmful packages are collected yet |

## When you change the engine

In the same pull request:

1. Raise `DECISION_VERSION` if a verdict can change.
2. Add a record here with the verdicts before and after.
3. Add a row to the right table above.
4. If the reason is new, write it in a [decision document](../../README.md#design-decisions).
