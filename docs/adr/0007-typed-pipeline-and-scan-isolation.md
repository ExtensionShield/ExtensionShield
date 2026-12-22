# ADR 0007: Typed Scan Pipeline, Scan Isolation and Narration Placement

- **Status:** Accepted (owner sign-off 2026-12-20; proposed 2026-12-19). §0 says which parts are implemented. A part marked proposed is decided here and not yet built; each is built and approved in its own change
- **Date:** 2026-12-19 (first drafted 2026-12-16 as "Scan Isolation, Narration Placement and Run Records"; extended to the typed coordinator, compare mode and the cutover)
- **Area:** Scan orchestration (`workflow/`, new `pipeline/` and `worker/`), package intake (`core/intake.py`, `core/store_download.py`, the upload handler in `api/main.py`), model clients and narration (`llm/`, `core/narration.py`), analyzers (`core/analyzers/`, `core/analyzer_runs.py`), the evidence record (`governance/evidence_record.py`), verification (new `tools/verifier/`)
- **Related:** [ADR 0001](0001-scoring-governance-decision-authority.md) (one decision authority), [ADR 0003](0003-scoring-calibration-corpus.md) (§7 before and after records), [ADR 0005](0005-scan-evidence-model.md) (§3 report-only trials, §4 evidence and replay contract), [ADR 0006](0006-evidence-graded-decision-table.md) (§3 contracts, §4 basis, §7 verdict rows, §10 required properties, §11 new analyzers)
- **Plan:** [scan isolation and typed pipeline rollout](../scoring/scan-isolation-rollout.md) holds the order of the milestones, the acceptance tests of each, and the phase records. This ADR holds the decision and the boundaries. Neither repeats the other.

## 0. What is implemented and what is proposed

| Part | Milestone | State |
|---|---|---|
| Model text only after the verdict, never for a private upload, and a permit on every model call (§8) | I1 | Implemented, #439 |
| A run record for every analyzer run (§6) | I2 | Implemented, #440 |
| Deadlines that stop work, and incomplete runs as coverage gaps (§6, §11) | I3 | Proposed |
| The package's SHA-256 at intake, before parsing (§5) | I4 | Implemented, #441 |
| Semgrep started with a fixed environment (§6) | S1 | Implemented, #442 |
| Evidence record version 1 (§9) | I5 | Implemented, #443 |
| Stable rule ids and evidence text in the record (§9) | | Implemented, #444 |
| Independent verifier and public conformance cases (§10) | I6 | Implemented, #448 |
| The typed coordinator beside the LangGraph workflow, with compare mode (§4) | I7 | Implemented, #449. The workflow still serves every scan |
| Cutover to the typed coordinator (§4, §14), in three steps: I8a, the production windows, the cutover by the setting | I8 | I8a implemented: the typed run seals its own record, the record names its path, and the compare line holds no package content (§4.6, §4.7). The production windows and the cutover are proposed. The workflow still serves every scan |
| Workers in shadow mode, with the isolation self-test (§12) | I9 | I9a implemented, #456: the launcher, the profile and the self-test, which no scan uses. Shadow mode is proposed |
| Workers enforced (§12) | I10 | Proposed |

Policy versions 1 and 2 (#445) are policy-document changes under ADR 0006 and
are not part of this ADR. Evidence records pin the policy they were decided
with (§9).

"Implemented" means merged and covered by tests. Nothing in this ADR is
described as deployed unless it is implemented.

## Context

A scan reads a package whose author controls every byte. The steps that read it
(unpacking, the code inventory, static rules) are the steps most exposed to
hostile input. They should hold nothing worth stealing and have no way to send
anything out.

ADR 0006 decides who issues a verdict: `resolve()`, from findings and coverage.
ADR 0005 decides what a scan records. Neither says what runs the steps of a
scan, where each step runs, what it may reach, where model-written text may
appear, or how a reader later confirms any of it. This ADR does.

The steps of a scan are connected today by a LangGraph state graph, which the
project inherited from ThreatXtension with the step names and the state fields
(`docs/NOTICE`). The graph's part is small: it calls one step after another,
merges what each step returns into one shared state, and drops keys the state
does not declare. ExtensionShield already owns everything a verdict rests on:
the evidence model, the decision policy and the record. The order of the steps
and the state passed between them are the remaining part of the security
boundary that a framework defines. The coordinator that the worker boundary
(§12) depends on should be code the project owns, can test as plain functions,
and can explain without a framework's semantics.

The aim is a result a security engineer can check without our software: which
bytes were scanned, what evidence was collected and under what isolation, and
why the verdict follows.

## Decision

### 1. Principles

1. Bytes are identified before they are parsed.
2. Code that parses package bytes has no network and no credentials.
3. Code that has network or credentials never parses package bytes.
4. Isolation is proven where the code runs. A scan records the isolation it ran
   under, and a claim that was not proven is not made.
5. Only `resolve()` issues a verdict (ADR 0001, ADR 0006). Model-written text is
   never evidence, coverage or a verdict input.
6. A step that did not complete is recorded as such and is never read as a
   clean result (ADR 0006 §7.3).
7. The process boundary and the deployment are separate decisions.
8. ExtensionShield owns its orchestration, its evidence model and its decision
   policy. Orchestration is plain Python. No framework decides the order of
   steps or how their results are merged.
9. Outside providers are optional. The open-source core scans, decides and
   verifies with no paid service and no key.
10. A change of orchestration changes no evidence, coverage, verdict, deciding
    row, reason, report field or API contract. It is shown equal on the same
    inputs before it serves a scan.
11. Integration boundaries are plain data with a version: the run record, the
    observation, the evidence record and the policy document. A new analyzer or
    provider meets them; they do not change for it.

Principles 2, 3 and 4 are met when workers are enforced (I10). §0 gives the
state of each part.

### 2. Current architecture (implemented)

The API's scan runner builds the workflow for each scan and runs it with the
scan's initial state. Eleven steps run in a fixed order; a step names the next
step and the state keys it changes. A step that fails sends the scan to the
cleanup step with status `failed`, and the scan ends with no verdict.

```mermaid
flowchart TD
    api["API scan runner<br/>api/main.py"] --> lg["LangGraph state graph<br/>workflow/graph.py"]
    lg --> route["extension_path_routing_node"]
    route -->|store page address| meta["extension_metadata_node<br/>store listing"]
    route -->|bare extension id| cs["chromestats_downloader_node"]
    route -->|uploaded or local file| dl["extension_downloader_node"]
    route -->|anything else| fail0(["failed: invalid input"])
    meta --> dl
    cs --> mp["manifest_parser_node"]
    dl --> mp
    mp --> an["extension_analyzer_node<br/>permissions, code rules, entropy, lookup"]
    an --> pc["privacy_compliance_node"]
    pc --> lk["listing_lookup_node<br/>store listing, when the store page step could not read it"]
    lk --> gov["governance_node<br/>gates, rules, project, derive, assess, resolve<br/>decision part of the evidence record"]
    gov --> nar["narration_node<br/>store scans only, after the verdict"]
    nar --> clean["cleanup_node<br/>run records, subject, record hashes"]
    clean --> done(["state returned to the scan runner"])
    done --> store["report, scan history, results file"]
```

Intake hashes the bytes before the archive is opened (§5). The analyzer step
runs each analyzer and writes one run record for each (§6). The listing lookup
reads the store listing again for a store scan whose store page could not be
read (§4.8). The decision step reads only the scan state. It calls the decision
table, the only verdict authority (ADR 0006), and writes the decision part of
the evidence record. Narration runs after it (§8). The scan
runner stores the report, the scan history and the record; serving, the
database and authentication are outside the steps.

### 3. Target architecture

```mermaid
flowchart LR
    subgraph coord["Typed coordinator: plain Python, owns order and state"]
        direction TB
        intake["Intake<br/>SHA-256 and size as bytes arrive"]
        unpack["Unpack"]
        analyzers["Analyzers<br/>one run record each"]
        lookups["Lookup lane<br/>listing, outside providers"]
        decide["Decision<br/>project, derive, assess, resolve"]
        record["Evidence record"]
        narrate["Narration<br/>after the verdict, store scans only"]
        report["Report"]
        intake --> unpack --> analyzers --> decide
        lookups --> decide
        decide --> record --> narrate --> report
    end
    subgraph workers["Workers: no network, no credentials"]
        w1["unpack worker"]
        w2["analyzer workers"]
    end
    unpack -.->|"staged bytes, limits, deadline"| w1
    analyzers -.->|"read-only input"| w2
    w2 -.->|"run record and observations"| analyzers
    verifier["Independent verifier<br/>record and policy file only"]
    record --> verifier

    classDef proposed stroke-dasharray: 5 5
    class workers,w1,w2,lookups proposed
```

Dashed parts are proposed: the workers (I9, I10) and the lookup lane as a
stage of its own (§7). The verifier is implemented (I6). The coordinator is
implemented beside the workflow (I7) and serves no scan until the cutover
(I8). The stages inside it run today as workflow steps.

| Component | Network | Credentials | Package bytes | Produces | State |
|---|---|---|---|---|---|
| Coordinator | Database only | Yes | Never opens them | Job state, the evidence record, the verdict through `resolve()` | Implemented beside the workflow (I7). The LangGraph workflow serves every scan until the cutover (I8) |
| Package intake | Store hosts only | At most the key of the source it downloads from | Receives and hashes, never parses | Staged bytes, SHA-256, size, source | Implemented (I4) |
| Workers: unpack, then one per analyzer | None | None | Yes | One run record each, with observations | Proposed (I9, I10). Analyzers run in the API process today |
| Lookups | Their own hosts | Their own key | Never | Runs with method `lookup` | Partly implemented: the listing lookup runs as its own step before the decision (§4.8), and one lookup writes a run record (§7) |
| Decision | None | None | Never | Findings, assessments, verdict, deciding row, reasons | Implemented (ADR 0006) |
| Narration (optional) | Model provider | Model key | Never | Commentary stored beside the report | Implemented (I1) |
| Verifier | None | None | Never | Agreement or disagreement with a stored decision | Implemented (I6) |

### 4. The typed coordinator

1. **Steps are plain functions.** A step takes the scan state and returns a
   `Step`: the name of the next step and the state keys it changes. The list of
   steps and the first step are data (`pipeline/steps.py`). The workflow and the
   coordinator run the same step functions; neither has a copy of the other's.
2. **Same state rules.** The coordinator applies the rules the graph applies
   today, so a step cannot tell which one runs it: a key the state does not
   declare is dropped, a step's changes replace the keys it names, a step sees
   its own copy of the top level of the state, and an exception in a step
   propagates to the scan runner.
3. **Refusals.** The coordinator refuses an unknown step name, a step that
   would run a second time in one scan, and a return value that is not a
   `Step`. Each ends the scan as a failure with no verdict.
4. **No framework.** The coordinator and the step functions import nothing
   from LangGraph or LangChain. Only `workflow/graph.py` imports LangGraph, until
   it is removed (§14).
5. **One setting selects the path:** `SCAN_PIPELINE` = `langgraph` (the
   default), `typed` or `compare`. An unknown value selects `langgraph` and logs
   a warning. Changing it needs no code change and no migration. The service
   logs the path it runs when it starts, named from the three, never the
   setting's own text.
6. **Compare mode.** The workflow runs the scan and its result is served. The
   coordinator then runs the same scan in lockstep, step by step, from the
   inputs the workflow's steps were given:
   - A step that reaches outside the process or writes outside the scan (the
     store listing, downloads, lookups, the analyzers, narration and cleanup)
     is not run a second time. The coordinator is given that step's recorded
     answer. Compare mode therefore makes no outside request and no model
     request of its own.
   - Every other step runs again, the decision step included. Its input, its
     next step and its changes are compared with the workflow's, and so is the
     final state, leaving out a list of clock and duration fields fixed in the
     code.
   - Cleanup's file work is not done twice: its input is compared and the
     typed run is given the workflow's file list. The typed run then seals its
     own evidence record from its own state, as cleanup does. Nothing is
     copied from the workflow's record. The two records are compared field by
     field, and each must be whole on its own and name its own path (§4.7).
   - Differences are logged by place, never by value, so a log holds no package
     content. Compare mode logs one line for each scan, at warning level. It
     holds how each path ended, whether each sealed a record, the time each
     took, step names from a fixed list, an error's type and the step that
     raised it but never its message, the places that differ with every name
     outside a fixed list written as `*`, the record hash of each record, and
     when the typed record was sealed. It holds no scan id, extension or upload
     id, file name, path or setting value. The typed run's own log records are
     kept out of the logs and counted in the line. A failure of the typed path
     is logged and never changes what is served. Neither is a failure of the
     comparison's own work: it is in the line as its exception type and the
     stage it came from, the comparison is not the same, and the workflow's
     result is served. The only exception compare mode raises is the
     workflow's own.
7. **One record.** Both paths write the same evidence record. From version
   `1.1` the record names the path that wrote it, `scan.coordinator`:
   `langgraph` or `typed`. The field is outside the content hash, so the two
   paths' records of the same evidence have the same content hash. It came
   with I8a, the first step of I8, so that compare mode checks each path's
   record on its own and history written by either path stays readable after
   the cutover. The verifier refuses a `1.1` record that does not name one of
   the two paths, and reads `1.0` records as before.
8. **The listing fetch.** The decision step used to fetch the store listing
   itself when the metadata step had none. That read now runs in its own step,
   `listing_lookup_node`, just before the decision step and in the same cases:
   a store scan whose store page could not be read and that no other source
   gave details for. An upload, a local file and a bare extension id are never
   looked up. A page that cannot be read gives a listing marked failed, as
   before. The decision step reads the result from the scan state and reaches
   nothing outside the scan, as ADR 0005 §4.5 and §7 below require. The result
   is not stored or shown, and the lookup writes no run record yet (§7). The
   before-and-after comparison is in
   [its record](../scoring/2026-12-listing-lookup-diff.md).

### 5. Package identity and provenance (implemented, I4)

1. Intake computes the SHA-256 and size of the bytes as they arrive. This hash
   is the subject id of ADR 0005 §4.1. A scan does not start without it.
2. Intake records where the bytes came from (store, mirror, upload or local
   file) and when.
3. Container type, signing key and signature state are observations about that
   subject, read after it is named. They are not its identity.

### 6. Analyzer contracts and run records

The `AnalyzerRun` and `Observation` contracts of ADR 0006 §3 and the outcomes
of ADR 0005 §4.3 apply unchanged. The record that implements them is the run
record of I2, stored in the evidence record's `runs`
([evidence record](../scoring/evidence-record-v1.md)).

| Field | Implemented (I2) | Proposed |
|---|---|---|
| `outcome`, `reason`, `scope` | As ADR 0006 §3 | |
| `error.class` | `timeout`, `crash`, `tool_missing`, `invalid_output`, `invalid_input`, `limit`. `invalid_input` is the package's own fault, such as a manifest naming a script the package does not hold | `worker_unverified` (I10) |
| `error.ended` | `returned`, `killed`, `abandoned` | |
| `duration_ms`, `soft_deadline_ms`, `late` | A run past its soft deadline is recorded as late and its result is used. `duration_ms` and `late` are outside the content hash | A deadline that stops the work (I3) |
| `trial` | | True for an analyzer not yet promoted (ADR 0006 §11). `assess()` ignores a trial run. Added with the first trial analyzer |
| `isolation` | | An attestation id, or `none` (§12). Added with I9 |

`trial` and `isolation` are new fields of a `1.x` record: a reader of `1.0`
reads them, because both record hashes cover fields a reader does not know.

Semgrep is started with an explicit environment (S1): a fixed list of
variables, and nothing else from the process that starts it.

Rules for an outside tool:

1. It reports observations. It never reports a claim, a grade or a verdict.
2. Its method is set by the adapter we own, never by the tool. The tool's own
   severity is kept for reference and has no effect.
3. Its license permits the way it is run, and ADR 0005 §3 has cleared it for
   trial.

### 7. Lookups and outside providers

Items 1 to 3 are the rules for the lookup lane. Today one lookup writes a run
record with method `lookup`. The store listing is read by the metadata step
and, when that read fails, once more by the listing lookup step before the
decision (§4.8), which writes no run record yet.

1. A lookup receives the extension id and never the package. Its result is a run
   with method `lookup`, so its findings have basis `asserted` (ADR 0006 §4),
   capped by the policy. It is stored with its retrieval time and content hash.
2. No lookup runs inside or after the decision step, and replay performs none
   (ADR 0005 §4.5).
3. A failed lookup is a stated gap in context. It is not a gap in code coverage.
4. A provider signal follows ADR 0005 §4.4: it is report-only first, never
   blocks alone, is never required for ALLOW and never grants one. Reputation
   and listing facts with no registered claim are context (ADR 0006 §8).
5. Every provider is optional. A scan with no provider configured completes and
   decides; the missing context appears in the scope note.

### 8. Narration and private uploads (implemented, I1)

1. Any model-written text is narration. It is produced only after `resolve()`
   has returned.
2. Narration reads a redacted decision record: claim ids, rule ids, counts and
   declared permissions. It never reads package source text.
3. A private upload is never narrated. No model request is made for it, while
   it is scanned or when its report is read. A scan counts as a store scan only
   when both its source and its input say so. A setting that let an
   organization turn narration on for its uploads would be its own reviewed
   change; none exists.
4. Narration is stored beside the report and labeled as commentary. It is never
   written into the evidence record and never read by `project()`, `derive()`,
   `assess()` or `resolve()`.
5. A model client refuses a call that does not carry a narration permit. Only
   the narration module grants one.

### 9. Evidence, policy and replay

1. The evidence record (I5, [version 1](../scoring/evidence-record-v1.md))
   holds the subject, the runs, the decision table's inputs, what it derived,
   the decision, and a hash or version of every input that can move a verdict.
   It names the checks it supports: verdict replay, independent derivation and
   analyzer rerun.
2. The policy document is data, `scoring/policy/policy-<version>.json`. A
   record pins the version and hash of the document it was decided with. Older
   documents stay beside the current one, so a record can be checked against
   the document it names.
3. Replay is a pure function of a record and the policy document it pins, with
   no lookup and no network (ADR 0005 §4.5). Stored reports are never rewritten.
4. Rule ids and evidence text in a record do not depend on where the scanner
   was started or on the process (#444).
5. The scanner owns the evidence model and the policy. An outside tool, a
   provider or the verifier reads them; none of them changes them.

### 10. Independent verification (implemented, I6)

```mermaid
flowchart LR
    rec["Evidence record<br/>version 1"] --> v
    pol["Policy file it pins<br/>scoring/policy/policy-N.json"] --> v
    subgraph v["Verifier: tools/verifier, Node, no packages, no scanner code"]
        direction TB
        c1["Check kind, version and both record hashes<br/>check the policy file and the pinned hash"]
        c2["Derive observations, findings and grades<br/>from the inputs and the policy alone"]
        c3["Derive assessments, deciding row,<br/>ordered reasons and verdict"]
        c4["Compare each with what the record states"]
        c1 --> c2 --> c3 --> c4
    end
    v --> out["Machine-readable result<br/>agree, disagree or refused, with every difference"]
    replay["Scanner replay<br/>governance/evidence_record.py"] -.->|"same question, scanner's own code"| out
```

1. Independent derivation is done by a program that shares no code with the
   scanner: plain JavaScript on Node with no packages, in `tools/verifier/`. A
   second language catches behavior that depends on Python.
2. It reads one record and the policy file it pins. It needs no database,
   network, model, key or scanner run.
3. It checks the record's kind and version, both record hashes, the policy
   file's hash and the pinned policy hash, and refuses what it does not
   support: another record major version, a version-0 record, a policy version
   it does not know.
4. It derives the observations, findings, grades, assessments, deciding row,
   ordered reasons and verdict from the record's inputs and the policy alone.
   What the record states about them is checked, never used.
5. Its result is deterministic and machine-readable, and it exits nonzero on
   any disagreement or refusal.
6. Public conformance cases with synthetic data cover every verdict row and
   every grading cell. The verifier and the scanner must agree on each.
7. What it proves is bounded. Gate results are trusted inputs: whether a gate
   should have fired is not derived again. A record hash shows the record is
   whole, not who wrote it, so a record from an untrusted source is not
   authenticated. Without the package bytes no analyzer can be rerun. The
   verifier does not show that an analyzer is accurate.

### 11. Errors and coverage

1. Outcomes, coverage and their effect on a verdict are decided by ADR 0005
   §4.3 and ADR 0006 §7.2 and §7.3: a run that did not complete gives a coverage
   gap and no finding, and coverage never conceals a violation.
2. Until I3, a run past its soft deadline is recorded late and its result is
   used. With I3, a deadline stops the work and the run becomes an `error` with
   class `timeout`, which ADR 0006 §7.3 turns into a coverage gap. Each part of
   I3 is its own verdict change, with its own before and after record.
3. A step that fails ends the scan as a failure with no verdict, and the
   previous report stays in place (ADR 0005 §4.5). Both coordinators end the
   same failures the same way, with the same message.
4. A package refused at intake or while it is unpacked ends the scan as a
   failure with no verdict, before any analyzer runs. Both coordinators end it
   at the same step with the same message.

### 12. Workers and proof of isolation (proposed, I9 and I10)

1. Unpacking and each analyzer run in their own process. A worker receives a
   read-only path to its input, its limits and its deadline. It returns one run
   record (ADR 0006 §3) with its observations.
2. The coordinator validates each record against the schema and caps its size.
   A record that fails validation is an `error` run.
3. A worker profile has all of these properties:

| Property | Requirement |
|---|---|
| Network | None. No socket of any family can be created |
| Credentials | None. An explicit environment, and the coordinator's environment and memory are unreadable |
| Filesystem | Read its input. Write its own scratch folder. Nothing else |
| Other processes | Cannot signal or trace them |
| Handles | None inherited beyond standard input, output, error and the result channel |
| Limits | Memory, CPU time, file size, open files and process count. A wall-clock deadline enforced by ending the worker's whole process group |
| Privileges | Cannot gain any |

4. A self-test starts a real worker under the real profile and has it attempt
   each forbidden action. A check passes when the attempt is refused. The
   self-test also runs each bundled tool restricted and unrestricted on a fixed
   sample and requires identical output.
5. The result is an attestation: profile id, runtime and kernel id, each check
   with its result, and the time. Every run record names the attestation it ran
   under.
6. Failing closed:
   - Without a valid attestation for the current runtime, enforcement cannot be
     turned on.
   - With enforcement on and no valid attestation, a scan ends as a failure with
     class `worker_unverified`. No verdict is issued and the current report
     stays in place (ADR 0005 §4.5). Analysis never falls back to code outside a
     verified worker.
   - A worker lost during a run gives an `error` run and a coverage gap for its
     dimension (ADR 0006 §7.3).
   - While enforcement is off, every record states `isolation: none`.
7. **Stage 1.** Workers are child processes in the API's container. This stage
   is allowed only on a runtime where the self-test passes. **Stage 2.** Workers
   run in a separate runtime that is given no secrets and has no route out, with
   the same worker protocol. Stage 2 is required when the self-test fails on the
   production runtime, when any analyzer executes extension code, when a
   contract requires it, or when workers measurably disturb the API. A queue or
   a separate service is adopted for a measured need only.

### 13. Compatibility

1. The API's routes, request and response fields, authentication and database
   schema do not change in I6, I7 or I8. A test holds the response fields to a
   recorded snapshot.
2. Reports keep their fields and meaning. The stored scan keeps its shape, and
   readers of records written before this ADR, including version 0, keep
   working.
3. The typed coordinator keeps the step names and state fields of the
   workflow, so logs, stored reports and the timeline of a scan read the same
   under either path.
4. Settings keep their names and defaults. `SCAN_PIPELINE` defaults to
   `langgraph` until the cutover changes it.

### 14. Migration sequence and rollback

| Order | Change | Verdict effect | Rollback |
|---|---|---|---|
| I1 | Narration placement and the upload rule (§8) | None | Revert |
| I2 | Run records with outcomes and durations, reported only (§6) | None | Revert |
| I3 | Deadlines and the coverage mapping for incomplete runs (§11). One change per analyzer | Allow to review possible. Each has its own record | Previous policy version |
| I4 | SHA-256 at intake, before parsing (§5) | None | Revert |
| I5 | Evidence record version 1 (§9) | None | Stop writing |
| I6 | Independent verifier and conformance cases (§10) | None | Remove the tool |
| I7 | Typed coordinator beside the workflow, compare mode (§4) | None. The workflow serves | `SCAN_PIPELINE=langgraph`, or remove `pipeline/` |
| I8 | Cutover to the typed coordinator | None, shown by compare mode | The setting, for one release: until the removal gate |
| I9 | Workers in shadow mode, with the self-test (§12) | None. Shadow results are not served | Setting `off` |
| I10 | Workers enforced (§12) | Open failures and coverage gaps possible. Listed for approval | Setting back to `shadow` |

Two changes waited until both comparisons of I7 passed, each with its own
record: moving the listing fetch to the lookup lane (§4.8), which is done, and
the record field naming the path that wrote it (§4.7), which came with I8a, the
first step of I8.

```mermaid
sequenceDiagram
    autonumber
    participant Owner
    participant Local as Local comparisons
    participant Prod as Production
    participant V as Verifier
    Note over Local: I7, default stays langgraph
    Local->>Local: A, deterministic: same bytes, recorded analyzer output, three hash seeds
    Local->>Local: B, live: real analyzers, passes old, new, new, old
    Local->>Owner: results, every difference with its cause
    Owner->>Prod: approves compare mode for a coverage pilot, sized after the baseline
    Prod->>Prod: workflow serves, typed path compared in lockstep
    Prod->>V: every record the typed path sealed in the sample, rebuilt from the stored record and the compare line
    V-->>Owner: agreement on each, or the differences
    Owner->>Prod: rollback drill: setting back, next scan served by the workflow
    Note over Owner: the typed path runs live in staging
    Owner->>Prod: I8: SCAN_PIPELINE=typed
    Note over Prod: LangGraph stays installed for one release as the rollback: until the removal gate
    Owner->>Prod: remove the workflow code and the langgraph dependency, NOTICE updated in the same change
```

Acceptance tests for each milestone are in the
[rollout document](../scoring/scan-isolation-rollout.md). In summary:

- **I3.** An injected timeout in each analyzer ends as a coverage gap and row
  R5, never as a clean result. No process of a stopped run is left. Each part
  is authorized by its own verdict diff.
- **I6.** The verifier agrees with the scanner on every version 1 record in the
  frozen sets and on every conformance case, for verdict, deciding row and
  ordered reasons. Changing any single grading cell or row in a copy of the
  policy makes at least one case fail. It runs from a copy that holds only its
  folder, the cases and the policy files. CI runs the public cases. Met in
  #448 ([record](../scoring/2026-12-independent-verifier-diff.md)).
- **I7.** The deterministic comparison shows no difference outside a list of
  volatile fields written before it ran. The live comparison shows equal
  verdicts and deciding rows, and every difference in findings or coverage has
  a recorded analyzer cause that the same path shows against itself at a
  similar rate. Passed on 2026-12-20 with an exception for three items, each
  tracked separately, in #449
  ([record](../scoring/2026-12-typed-pipeline-compare.md)).
- **I8.** In three steps. I8a, local: the typed run seals its own record from
  its own state, the record names its path, and the compare line holds no
  package content; a planted difference in the typed record is found.
  Production windows: compare mode in production for one window, a coverage
  pilot sized after the baseline query. It must hold a store scan with a live
  listing, an upload of the owner's own, two of the owner's scans started
  together and one input that ends without a decision, or it is inconclusive,
  never passed; the owner's own scans run within the normal daily limits.
  Users' private uploads are never exported, and a window in which one ran is
  run again. The window passes with zero verdict differences and every
  evidence difference explained, the verifier agreeing with every record the
  typed path sealed, and a rollback drill. No mode change happens before a
  date the owner sets. Before it, a merge to master may land when no scan is
  running, up to 24 hours before the date; in those last 24 hours nothing
  merges and nothing restarts. An emergency rollback to LangGraph is always
  allowed. The stop conditions are the owner's, set before compare mode is
  first set. The cutover: the production setting, after the typed path has run
  live in staging, with LangGraph kept for one release. During the typed
  period, merges that do not touch the scan path are allowed when no scan is
  running, and merges that touch it wait. One release is the removal gate: the
  typed path has served the same coverage list, at least 50 clean typed scans
  over at least 3 days (each served by the typed path, with a record the
  verifier agrees with and no stop condition raised for it; a floor for the
  removal, not for the switch), and a tagged rollback build with its Railway
  deployment recorded. After a rollback, the reports the typed path sealed are
  listed and scanned again on LangGraph.
- **I9 and I10.** The self-test's checks pass in CI and on the built image; a
  hostile set ends each case as a typed `error` run inside its deadline; the
  production attestation is approved separately before enforcement.

### 15. Future analyzers and providers

```mermaid
flowchart LR
    subgraph analyzers["Analyzers, report-only first (ADR 0006 §11)"]
        sg["Semgrep rulepacks<br/>implemented"]
        yara["YARA or YARA-X"]
        ast["JavaScript AST analyzers"]
    end
    subgraph providers["Optional providers, lookup lane"]
        ti["Threat intelligence and<br/>reputation services"]
    end
    adapter["Adapter we own<br/>sets method and subject"]
    contract["Run record and observations<br/>ADR 0006 §3, versioned"]
    registry["Claim registry and policy document<br/>versioned data"]
    decide["project, derive, assess, resolve"]
    recordn["Evidence record"]
    consumers["CI and GitHub Actions,<br/>other security platforms,<br/>self-hosted deployments"]
    sg --> adapter
    yara -.-> adapter
    ast -.-> adapter
    ti -.-> adapter
    adapter --> contract --> decide
    registry --> decide
    decide --> recordn --> consumers

    classDef proposed stroke-dasharray: 5 5
    class yara,ast,ti,consumers proposed
```

These are boundaries, not commitments: no integration in the diagram other
than Semgrep is planned by this ADR.

1. A new analyzer or provider enters through an adapter we own. It declares its
   method, writes a run record for every subject and emits observations with
   content hashes (ADR 0006 §11). It maps to registered claims or proposes new
   ones as a registry change.
2. It runs report-only and marked trial until the owner promotes it with a
   verdict diff (ADR 0005 §3). Nothing after collection changes shape.
3. A provider is a lookup (§7). It receives the extension id, never the package,
   and its findings are capped at basis `asserted`.
4. Outside systems read the evidence record and run the verifier. They do not
   call into the scanner's code.

### 16. ThreatXtension attribution

`docs/NOTICE` lists the workflow's step names, state fields and graph as
inherited from ThreatXtension, with the other inherited parts.

1. The change that adds the typed coordinator keeps the inherited step names
   and state fields, and says so in `docs/NOTICE` in the same change.
2. The change that removes the workflow code updates `docs/NOTICE` in the same
   change.
3. Replacing any other inherited component follows the same rule. The license
   terms and the upstream copyright notice stay.

## Consequences

- One more path exists until the cutover, and the setting chooses it. The
  workflow stays the default and the rollback until a release after I8.
- Compare mode costs the local steps a second time, not the analyzers, the
  lookups or a model call.
- A scan starts more processes once workers arrive. Its time and memory are
  measured before enforcement.
- Some scans that complete today will end as an open failure or a review once
  deadlines and workers are enforced. Each such change is listed for approval.
- Narration sees less, and a private upload gets none.
- The word "isolated" appears in a report only with an attestation behind it.
- The step contract, the worker protocol, the evidence record and the
  conformance cases are plain data, so each survives a change of language,
  scanner, database or host.

## Non-goals

- A plugin marketplace, a general plugin loader or speculative extension
  points.
- Another orchestration framework in place of LangGraph.
- A queue or a separate service without a measured need.
- Any change to the decision policy, a detection rule, the API, authentication,
  the database schema or report semantics as part of I6, I7 or I8.
- New outside providers, or any new network activity.
- A claim that the verifier proves analyzer accuracy or authenticates a record.
- Calibration. The policy's calibration is a separate track (ADR 0006 §12).
- Lifting ADR 0004's deferral.

## Not decided here

The production runtime. Whether package bytes are kept, for store packages and
for private uploads. Whether the store's signed package becomes the first
source. Deadline values and the required runs per dimension, which belong to
the policy document. The size and period of the production compare sample, and
the date the workflow code is removed. When narration stops using the LangChain
packages. Any runtime analyzer, and lifting ADR 0004's deferral. Whether an
organization exception may accept a violation (ADR 0006, decision D4).
