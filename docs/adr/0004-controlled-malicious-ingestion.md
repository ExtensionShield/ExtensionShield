# ADR 0004: Controlled Malicious Ingestion — Scope Decision

- **Status:** Proposed (awaiting sign-off; not yet Accepted). Revision 1 drafted 2026-12-18, also awaiting sign-off.
- **Date:** 2026-07-10; revision 1 2026-12-18
- **Area:** Known-bad test set (kept outside the repository), existing analyzers (`src/extension_shield/core/analyzers/`), docs (`docs/adr/`, `docs/scoring/`)
- **Related:** [ADR 0003](0003-scoring-calibration-corpus.md) (labels §4, target §6, amendment 1 A1 and A4; status unchanged by this ADR), [ADR 0005](0005-scan-evidence-model.md) (§5.4: malicious-class metrics are "not measured" while this ADR defers), [ADR 0006](0006-evidence-graded-decision-table.md) (the decision table that measurements replay through), [`malicious_source_decision.md`](../scoring/malicious_source_decision.md) (#282; revision 1 changes its source of record)

## Revision 1 (2026-12-18, proposed)

The 2026-07-10 text was written to feed reweighting (PR-4/PR-5). ADR 0003's
amendment 1 (also proposed) withdraws those, and phase 7.6 removed the weights
from the code. Revision 1 rewrites this ADR for a known-bad test set used to
measure the scanner. The 2026-07-10 text is in the git history. **The decision
stays DEFER and the status stays Proposed.**

- **Purpose:** measure how many known-bad packages the scanner catches, and
  develop rules on part of the set. No reweighting.
- **Labeling:** a two-source rule, Google's store label plus a primary research
  report. VirusTotal, this scanner's findings and other automated verdicts are
  excluded by name. The 2026-07-10 text accepted VirusTotal detections and SAST
  findings as corroboration.
- **Sources:** Google's "Malware" label, as recorded by a public research
  dataset, becomes a source of record. chrome-mal-ids stays cited, as an index
  of reports.
- **A separate rule** for extensions that shipped a malicious version and stayed
  listed.
- **Sign-off options** for each gate, for the owner to choose. Until the owner
  chooses, the 2026-07-10 gates apply unchanged.
- **Second reader:** defined here. The 2026-07-10 text cited ADR 0003 §7 for a
  two-review sign-off, but §7 is the before/after report and defines no second
  reader.
- **Package sources** in a fixed order, each needing the owner's written OK, and
  an identity check on every package.
- **Controls:** password-protected archives at rest and a retention limit are
  added. None is removed.
- **Current tree:** the analyzer allowlist, the excluded network steps and the
  outcome states now match the code and frozen evidence bundles. The steps built
  around committed signal packs are gone.

## Context

The scanner's catch rate on known-malicious extensions has never been measured.
No labeled malicious package exists in the project (the
[ADR 0003](0003-scoring-calibration-corpus.md) inventory counts 0 real cases),
and [ADR 0005](0005-scan-evidence-model.md) §5.4 reports malicious-class metrics as
"not measured" while this ADR defers.

A pilot known-bad list now exists: 30 Chrome extension ids with citations, built
on 2026-12-18 from public sources and kept outside the repository. No package
was downloaded, installed or opened to build it. 20 ids are for rule work. The
other 10 are a holdout of whole campaigns, the most recent by first-seen date,
with no campaign on both sides. Every id meets the two-source rule in
*Labeling*. None of the sources read gives a package hash for any of them.

Measuring the scanner on that list needs the packages behind the ids, and that
is what this ADR gates. It is critical to frame this accurately:

- **This does not build a scanner.** The analyzers already exist in-repo
  (`src/extension_shield/core/analyzers/`), and evaluation runs replay frozen
  evidence bundles through the decision table
  ([ADR 0003](0003-scoring-calibration-corpus.md) A4,
  [ADR 0006](0006-evidence-graded-decision-table.md)).
- **The new risk surface is not analysis. It is malware acquisition, storage
  and handling, plus unresolved legal and terms-of-service questions.** Those,
  not the scanner code, are what this decision weighs.

### Why a store label and a report, and not VirusTotal

The "Did I Vet You Before?" study
([arXiv 2406.00374](https://arxiv.org/abs/2406.00374)) recorded Google's vetting
labels for Chrome Web Store extensions from March 2020 to March 2024. Of the
5,647 extensions Google labeled as malware, 95% had never been seen by
VirusTotal and only 1% were flagged there, so VirusTotal can't serve as a label.
The study also inspected by hand the 90 malware-labeled extensions that had at
least 100,000 installs when they were removed and were unknown to VirusTotal,
and found no clear reason for the label on 29 of them. So the store label alone
isn't enough either.

## Decision

**DEFER** (unchanged by revision 1). Do **not** authorize acquisition, storage,
extraction, analysis or scanning of any malicious package at this time. Legal
and terms-of-service clearance has not been established (see *Legal / ToS /
ethics*), and per the project's standing rule, **uncertain legal clearance means
defer, not approve.** Two of the sign-off options below would override that
rule; none is chosen.

This ADR records the *shape* of a future controlled pilot so the deferral is
actionable, but authorizes **none** of it. Lifting the deferral requires
**both** hard gates to pass, in writing, under the sign-off option the owner
chooses for each (*Sign-off options*):

1. **Legal sign-off** on the Chrome Web Store terms, malware-handling and
   package-source questions.
2. **Security sign-off** on the malware-handling controls (*Guardrails*).

Until the owner chooses, the 2026-07-10 rule applies to both: independent
counsel signs the legal gate, an independent security review signs the security
gate, and analyst judgment can't substitute for either.

### Purpose

- **Measure** how many known-bad packages the scanner catches, by replaying
  their frozen evidence bundles through the decision table.
- **Develop rules** on the 20 rule-work ids only. The holdout is used only to
  measure: no rule is ever developed or tuned on it.
- **No reweighting.** The weights are retired
  ([ADR 0006](0006-evidence-graded-decision-table.md)).
- The **false-alarm rate** comes from the known-good test set, outside this ADR.
- **No per-extension result is ever committed.** Aggregate numbers stay in
  private documents and go into the repository only when the owner decides.
- The list counts toward the malicious target of
  [ADR 0003](0003-scoring-calibration-corpus.md) §6 only once its packages are
  scanned under this ADR.

### Staged authorization (each action is separately gated)

Approval of any one action **never** implies the next. Each action after the
first needs its own explicit, written authorization from the owner:

1. **Reading and citing** public malicious-id datasets and research reports, and
   **reading public store pages** anonymously (the page only, never the install
   button). Allowed; commits **no** ids. The pilot list used only this action.
2. **Reading Google's malware flag** for an id from Google's extension update
   service. *Not authorized.* It needs the legal gate and is an open legal
   question (question 7). It is the only way past the store-label cut-off
   (*Sources of record*).
3. **Downloading** a package, from a source in *Package sources*. *Not
   authorized.*
4. **Retaining** it in quarantine. *Not authorized.*
5. **Extracting / parsing** it. *Not authorized.*
6. **Running allowlisted static analyzers** over the extracted files. *Not
   authorized.*
7. **Recording results:** frozen evidence bundles kept outside the repository,
   and aggregate numbers committed only when the owner decides. *Not
   authorized.*

Actions 3 to 7 need both gates. This ADR concerns only whether action 2 onward
may ever be *designed*; it green-lights none of them.

### Analyzer allowlist boundary (critical)

Any future approval may cover **only an explicit allowlist of steps
demonstrated, not assumed, to run statically and fully offline.** Checked
against the tree at revision 1:

- **Network steps, excluded** (they contact outside services by design): the
  store listing read and the store liveness check; the package downloads, from
  the store or from chrome-stats.com; the chrome-stats.com lookup (the
  `chromestats` analyzer); and the narration step, in which an outside AI model
  writes the report's summary and layer text. VirusTotal is no longer part of
  the scan; if it returns, it is excluded too.
- **Candidates, allowlisted only after an offline demonstration:**
  `permissions`, `entropy`, `sast` with its helper modules (`code_inventory`,
  `script_paths`, `script_syntax`, `flow_scope`), the privacy compliance step,
  and the decision step on a local package. Given a store URL, the decision step
  reads the store listing, which is a network step.
- **One subprocess:** `sast` runs the installed Semgrep program in a subprocess,
  with the bundled rule files only, usage metrics and version checks off, and a
  minimal environment. The 2026-07-10 text listed `sast` as a candidate while
  forbidding any subprocess. Revision 1 permits this one subprocess by name, and
  no other.

Before allowlisting, each candidate must be run under network-deny with an
asserted zero-egress result, and confirmed to start no browser, no other
subprocess and no code from the package. No step is pre-approved by this ADR.

Any step that can make network requests, launch a browser, run extension
JavaScript, load native code from a package, or perform unbounded archive
extraction remains **out of scope** until separately reviewed and approved.

### Sources of record

- **Store side:** Google's vetting labels as recorded in the artifacts of "Did I
  Vet You Before? Assessing the Chrome Web Store Vetting Process through Browser
  Extension Similarity" ([Zenodo record 10977708](https://zenodo.org/records/10977708),
  CC BY 4.0; paper [arXiv 2406.00374](https://arxiv.org/abs/2406.00374)). The
  record describes its extension metadata as labeled by Google, and the paper
  says the labels were fetched from Google. CC BY 4.0 requires attribution: any
  file built from it cites the record and the license and says what was changed.
- **chrome-mal-ids**
  ([The Privacy Commons Institute](https://github.com/The-Privacy-Commons-Institute/chrome-mal-ids),
  CC BY 4.0) stays cited, as an **index of reports**. An entry counts only
  through the primary report in its SOURCE column. An entry whose SOURCE is a
  feed or a store page doesn't count. Its required attribution is "Extension IOC
  data sourced from chrome-mal-ids by The Privacy Commons Institute".
- Other public id lists are leads for finding reports, never a source.

**Known gap: the store-side cut-off.** The newest malware-labeled extension in
the study's file was last seen listed on 2024-02-29, and the crawl ended in
March 2024. Nothing labeled later can pass the main rule from this source. The
file gives the last date each extension was seen listed, not the date of the
label, and it holds 4,177 of the 5,647 malware labels the paper reports.
Reading Google's flag from its update service (action 2) is the only way past
the cut-off.

### Labeling

For this set, `malicious` needs **two independent sources**. An id without both
gets no label.

1. **Store side:** Google's "Malware" label for that id, from a file that says
   it records Google's label. A "Policy Violation" or "Minor Policy Violation"
   label, an unwanted-software removal, a missing store page, or a vendor saying
   Google removed the extension doesn't count.
2. **Research side:** a primary report that analyzed the extension, read at the
   report itself. The report's own linked id or IoC list, from the same author
   or publisher, counts as the report. A report that copies another counts once.
   A list that aggregates other sources counts only through the primary report
   it cites.

**Excluded by name**, as a source and as corroboration: VirusTotal detections;
this project's own scanner findings, from any analyzer or engine output
([ADR 0003](0003-scoring-calibration-corpus.md) A1); chrome-mal-ids' own static
analysis (TPCI-BEHAVIORAL) and its AI-assigned threat types; and any other
automated verdict. **Engine output is never ground truth.**

This rule is **stricter than [ADR 0003](0003-scoring-calibration-corpus.md)
§4**, which also accepts a confirmed remote-code or credential-exfiltration
finding as evidence for `malicious`. The stricter rule applies to this set;
ADR 0003 is unchanged.

The two sources are independent judgments, but not always independent
discoveries: a store removal often follows a published report.

#### Malicious versions that stayed listed

Extensions that shipped a malicious version and stayed listed (hacked and then
fixed, or sold and never removed) never get the store's "Malware" label, so the
main rule can't include them. They need a separate rule with all three of:

1. a primary report naming the malicious version;
2. a second independent source naming the same version: another primary report,
   or the extension publisher's own incident notice;
3. a package of exactly that version (*Package sources*).

Sold extensions the store did remove as malware go through the main rule.

#### Second reader

A second person reads each label from its citations alone, independently, and
confirms or disputes it before the label is used in any number. A disputed
label is dropped until both readers agree. The 2026-07-10 text cited
[ADR 0003](0003-scoring-calibration-corpus.md) §7 for this "two-review
sign-off", but §7 is the before/after report and defines no second reader, so
the rule is defined here.

**Open gap:** the project has one maintainer, so no second reader exists. Until
one does, every label is marked **single-reader**, and any number computed from
these labels says so.

### Package sources

In this order, each only with the owner's written OK (action 3):

1. **Ask the report authors**, who analyzed the packages.
2. **A sample service**, by hash where a source gives one.
3. **A paid store-history service.**

Each source's terms are part of the legal gate (question 8).

**Identity check before use.** Each package's extension id is checked against
its signed CRX header (the id derived from the header's public key, with a
valid signature), and its version against the version the sources name. A
package that can't be matched is excluded (`unmatched`).

### Sign-off options (not chosen)

The project has one maintainer and no counsel. For each gate the owner chooses
one option and records the choice here, dated. Until then the first option of
each gate applies, which is the 2026-07-10 rule. Revision 1 removes neither
guard. Under every option a person signs; analyst judgment can't sign a gate.

**Legal gate**

| Option | Who signs |
| --- | --- |
| L1 (the 2026-07-10 rule) | Independent counsel, in writing, on all the open questions |
| L2 | A one-off legal consult on downloading and holding samples (questions 1 to 3); the owner signs the rest |
| L3 | The owner alone |

What independent legal review would have covered: every question in *Open
legal / ToS / ethics questions*. They cover the Chrome Web Store terms
(questions 1, 2 and 7), holding malicious code and the extension publishers'
rights in their code (question 3), the licenses and upstream sources
(question 4), retention and deletion (question 5), ethics (question 6), and the
terms of each package source (question 8).

What the owner accepts by signing alone (L3), or by signing what a consult
didn't cover (L2):

- a reading of the store's terms or a package source's terms that turns out to
  be wrong, found only after packages were downloaded;
- holding malicious code with no outside view of the law where the owner lives;
- copying publishers' code for analysis with no opinion on whether research use
  is allowed;
- a retention and deletion plan that nobody outside the project checked;
- carrying all of this personally, with no professional advice to point to.

Under L2 the consult covers the second and third of these, and the first for
downloading from the store. The owner still carries the rest.

Choosing **L2 or L3 overrides this ADR's rule that uncertain legal clearance
means defer, not approve.** The override is recorded with the choice, never
implied.

**Security gate**

| Option | Who signs |
| --- | --- |
| S1 (the 2026-07-10 rule) | An independent security reviewer, in writing |
| S2 | The owner alone, against the written controls, with the zero-egress proof attached |

What an independent security review would have covered: the quarantine design
(where samples live, how they are protected at rest, what can reach them),
proof that the network is really off during a scan and not only configured off,
the archive limits against crafted archives, and proof that no allowlisted step
runs anything from a package.

What the owner accepts by signing alone (S2):

- a sample escaping quarantine onto the maintainer's machine, a backup or a
  synced folder;
- a scan that reaches the network, through a step not on the allowlist or a
  tool that follows a URL from a package;
- a parser or archive bug triggered by a crafted package;
- mistakes a second person would have caught.

## Options considered

- **APPROVE-WITH-STRICT-CONSTRAINTS** (unblock only a later pilot-design doc;
  authorize no acquisition, storage, extraction, analysis or scanning; keep
  legal and security as hard gates). *Rejected for now.* Even this soft form
  frames the direction as approved, and the standing legal rule requires
  deferral while clearance is uncertain. The pilot design is recorded here
  regardless, so nothing is lost by deferring rather than soft-approving.
- **DEFER** (pending the legal and security gates). **Chosen**, and kept by
  revision 1. Legal clearance is unverified and at least one official clause is
  potentially adverse; the honest position is to defer.
- **REJECT** (never ingest malicious packages). *Not chosen.* It would leave the
  scanner's catch rate on known-bad extensions unmeasured for good, without
  first seeking the clearance that could make a safe pilot possible.

Revision 1 adds the sign-off options. They change who may sign each gate, not
whether the gates exist, and none is chosen.

## Consequences

- The catch rate on known-bad extensions stays **not measured**
  ([ADR 0005](0005-scan-evidence-model.md) §5.4). This is the accepted cost of
  not opening a malware-handling, legally uncertain path prematurely.
- The pilot list exists only as ids and citations, kept outside the repository.
  It counts toward no target until its packages are scanned under this ADR.
- The path to measurement is explicit and gated: a sequence of separately
  authorized actions behind the legal and security gates.
- **This ADR commits no data. ADR 0003's status is unchanged.**

## Guardrails

### Legal / security are hard gates
No action from 3 to 7 proceeds until **both** gates are signed in writing under
the options the owner chooses; action 2 needs the legal gate. Until the owner
chooses, independent legal sign-off and an independent security review sign-off
are required, and analyst judgment can substitute for neither.

### Malware-handling controls (required of any future pilot)
Even *static* analyzers face zip bombs, malformed archives, path traversal and
parser bugs, so a pilot must require **all** of:

- **Network-deny isolation** (no egress; enforced, not best-effort).
- **Non-root execution** in a **disposable workspace**, destroyed after use.
- **Per-sample SHA-256 hashing + chain-of-custody** record.
- **Identity check** of every package against its signed header and the version
  the sources name (*Package sources*).
- **CPU / memory / wall-clock limits** on every analyzer run.
- **Archive limits:** bounded file count, bounded expanded size, bounded nesting
  depth; **reject symlinks and path-traversal** entries.
- **No browser rendering, no extension installation**, **no execution of any
  script, executable or native code from the package** (static parse only).
- **Quarantine separated from the repo** (never under the working tree; never
  in `extensions_storage/` or any committed path).
- **Password-protected archives at rest:** a package is stored only inside a
  password-protected archive, and unpacked only in the disposable workspace.
  *(Added by revision 1.)*
- **Retention limit** in days, set by the owner before any download. *(Added by
  revision 1; not set yet.)*
- **Verified deletion** when the retention limit is reached.
- **Sanitized logs**: no ids, names, developer info, URLs, paths or personal
  data.

### Privacy (ADR 0003 §5)
Revision 1 commits no per-extension entry, so ADR 0003 §5's anonymization has
nothing to act on. Frozen evidence bundles hold real extension data and stay
outside the repository ([ADR 0003](0003-scoring-calibration-corpus.md) A4). The
2026-07-10 score-neutrality check went with the score. If a per-extension entry
is ever proposed for commit, ADR 0003 §5 applies in full, fail-closed.

### Labeling
See *Labeling* under *Decision*: two sources, automated verdicts excluded by
name, a second reader, and single-reader marking while no second reader exists.

### Feasibility: outcome states
Many malicious extensions are removed, so packages may be hard to get and scans
may be partial. A pilot must classify every attempted id into exactly one state,
and **only the first is measured**:

- `measured`: a package was obtained and matched, scanned with allowlisted steps
  only, and its evidence bundle frozen outside the repository.
- `unavailable`: no package could be lawfully or technically obtained.
- `unmatched`: the package's id or version doesn't match the sources.
- `scan_failed`: an analyzer errored, timed out or hit a resource limit.
- `excluded`: out of allowlist or scope, or the label lost a source or was
  disputed by the second reader.

The catch rate is computed over `measured` ids only, and every result states the
count in each other state. Revision 1 replaces the 2026-07-10 states, which were
built around committed signal packs. Their `not_usable` state, an anonymization
failure, has no use when nothing per-extension is committed.

## Non-goals

- Not building or modifying a scanner (the pipeline already exists).
- Not changing the decision table, its rules, claims or policy, or any analyzer.
- Not authorizing any action from 2 onward.
- Not committing any corpus entry, evidence bundle, malicious id, hash, name or
  URL, per-extension list or per-extension result.
- Not changing ADR 0003's status.

## Legal / ToS / ethics

**This ADR asserts no legal conclusion.** It surfaces relevant official clauses
and open questions. Resolving them is the job of whoever signs the legal gate
under the chosen option (counsel, under L1), and that sign-off is a hard gate.

Relevant official policy (minimally quoted; publisher **Google**; *Google Chrome
Web Store Developer Agreement*, last updated **2021-05-04**, accessed **2026-07-10**,
<https://developer.chrome.com/docs/webstore/program-policies/terms>):

- On use/redistribution — the end-user grant is *"a non-exclusive, worldwide, and
  perpetual license to perform, display, and use the Products … in connection with
  Google Chrome."* (Analyst reading: a use license to end users in the Chrome
  context; it does not, on its face, speak to a third party retaining and
  statically analyzing others' extensions — an open question.)
- On access — *"You agree not to access (or attempt to access) the Web Store by any
  means other than through the interface that is provided by Google, unless you have
  been specifically allowed to do so in a separate agreement with Google."*
  (Analyst reading: potentially adverse to programmatic acquisition; whether it
  reaches CRX retrieval outside the Web Store UI, and whether this developer-facing
  agreement even binds a non-developer researcher, are open questions.)

See also the Chrome Web Store **Program Policies** index (publisher Google,
accessed 2026-07-10, <https://developer.chrome.com/docs/webstore/program-policies>).

### Open legal / ToS / ethics questions (for the legal gate)
1. Does any Google or Chrome Web Store term permit or prohibit **downloading** a
   specific third-party extension package for security research (action 3)?
2. Does the Developer Agreement bind a **non-developer** acting as a researcher,
   or only publishers?
3. Is there a **security-research / fair-use** basis, and any jurisdictional
   variation, for **retaining** (action 4) and **statically analyzing**
   (actions 5 and 6) a malicious sample, given the extension publishers' rights
   in their code?
4. What do the **CC BY 4.0** licenses of chrome-mal-ids and the Zenodo artifacts
   require (attribution), and are there obligations toward any upstream
   disclosure sources?
5. What **retention period** and **deletion proof** are defensible?
6. Are there ethical or responsible-handling duties (for example not
   redistributing live malware, not de-anonymizing victims)?
7. Is reading Google's malware flag from its extension update service
   (action 2) access "by any means other than through the interface" under the
   Developer Agreement, or otherwise restricted?
8. What do the terms of each package source allow (a report author sharing a
   sample, a sample service, a paid store-history service), and does getting a
   store package from a third party raise the same questions as downloading it
   from the store?

Each staged action is a distinct legal question; clearing one does not clear the
next. **Under option L1, if clearance remains uncertain after review, the
deferral stands.**

## Proposed pilot workflow (only if the deferral is later lifted under both gates)

Recorded for planning only. It **authorizes nothing**:

1. Start from the pilot list (kept outside the repository), with labels set under
   *Labeling* and read by a second reader, or marked single-reader.
2. For each id, try the *Package sources* in order, each with the owner's
   written OK. Record `unavailable` when none works.
3. Check each package's identity. Record `unmatched` on a mismatch.
4. Store packages in password-protected archives in the quarantine. Unpack and
   scan each only in the disposable workspace, offline, with allowlisted steps.
5. Freeze each scan's evidence bundle outside the repository
   ([ADR 0003](0003-scoring-calibration-corpus.md) A4) and record its outcome
   state.
6. Replay the bundles through the decision table. Develop rules on the 20
   rule-work ids only, and measure the holdout without changing any rule for it.
7. Keep results in private documents; commit only aggregate numbers, and only
   when the owner decides. Delete every package when the retention limit is reached,
   and record the deletion.

## Follow-up tasks

1. **Owner:** choose a sign-off option for each gate and record it here, dated.
2. **Legal gate** under the chosen option: the staged actions and the open
   questions above, ending in a written sign-off or a documented no-go.
3. **Security gate** under the chosen option: the malware-handling controls,
   ending in a written sign-off.
4. **Offline demonstration** of each allowlist candidate (network-deny, zero
   egress, no other subprocess), giving the concrete allowlist.
5. **Owner:** set the retention limit in days.
6. **Second reader:** name one when a second person exists. Until then labels
   stay single-reader.
7. Only if 1 to 5 pass: a separate **pilot-design doc** with the quarantine
   design and acceptance criteria, still authorizing no bulk work.

---

**Sources verified 2026-07-10:**
[chrome-mal-ids](https://github.com/The-Privacy-Commons-Institute/chrome-mal-ids)
— publisher The Privacy Commons Institute; **CC BY 4.0** (attribution required);
IDs + disclosure metadata only, **no CRX**.
[CWS Developer Agreement](https://developer.chrome.com/docs/webstore/program-policies/terms)
— publisher Google; last updated 2021-05-04.
[CWS Program Policies](https://developer.chrome.com/docs/webstore/program-policies)
— publisher Google. No source was relied on unverified.

**Sources verified 2026-12-18 (revision 1):**
[Zenodo record 10977708](https://zenodo.org/records/10977708): the "Did I Vet You
Before?" artifacts; **CC BY 4.0**; extension metadata with Google's labels, no
packages.
[arXiv 2406.00374](https://arxiv.org/abs/2406.00374): the study's paper (Moreno,
Vallina-Rodriguez, Tapiador); how the labels were collected, the VirusTotal
comparison and the hand inspection cited in *Context*.
[chrome-mal-ids](https://github.com/The-Privacy-Commons-Institute/chrome-mal-ids),
re-read: SOURCE holds the primary report an entry cites, or a feed's URL when
there is none; TPCI-BEHAVIORAL is its own static analysis.
