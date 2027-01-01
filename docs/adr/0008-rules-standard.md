# ADR 0008: Rules Standard

- **Status:** Accepted in part (owner sign-off 2026-12-25; §2.17 and the changes to §2.5, §2.8, §2.9 and §2.11 on 2026-12-26). Proposed, not accepted: a peer-reviewed study as a source (§2.3, §2.8), a store page that clears a flow of ordinary page data (§2.5), organization packs (§2.14), the last column of the table in §4, and the line in §5 about blocks that become reviews. Everything else is accepted. This ADR changes no verdict. Each rule change arrives as its own change
- **Date:** 2026-12-25
- **Area:** The bundled rules (`config/custom_semgrep_rules.yaml`, `config/flow_semgrep_rules.yaml`), the rulepacks (`governance/rulepacks/`), the gates (`scoring/gates.py`) and the rule register (`docs/rules/`)
- **Related:** [ADR 0003](0003-scoring-calibration-corpus.md) (amendment 1, before and after records), [ADR 0005](0005-scan-evidence-model.md) (§2.1, §2.2, §3), [ADR 0006](0006-evidence-graded-decision-table.md) (§9, §10, §11), [ADR 0007](0007-typed-pipeline-and-scan-isolation.md) (§6, §10, §11, §12, §15)

One fact, three questions, three answers.

## 1. Context

ADR 0006 grades a finding by the strength of its evidence. It does not say what
a rule must be before its finding reaches the table. That gap shows in the rules
as they were when this was written:

- Most code rules find a fact, such as a cookie read. The gates then treat some
  facts as verdicts.
- Some rules can block on one pattern match, and most of those block by their
  severity label, not by name.
- Two signals that several rulepack rules read are built from words in rule
  names and messages.
- No rule's citation resolves to a source anyone can open.
- Most code rules have no test that runs the real scanner and names the rule.
- A file Semgrep does not finish becomes a coverage gap. Nothing says how a rule
  change is compared when the unfinished files differ between two runs.
- One match can reach more than one area. A match that no gate names is counted
  in Security, and word searches over finding text feed Governance. So a change
  aimed at one area can move another.

## 2. Decision

### 2.1 Words

- A **fact** is one thing found in the package or on the store page. It carries
  its type, its place (file and line, or manifest key), the method that found
  it, and what could not be read.
- A **question** is asked by one area about facts.
- A **rule** is either a fact finder or a question. It is never both.
- A **grant** is an owner decision that lets a finding reach a higher result
  than its evidence gets by default.
- The **register** is the one list of all rules.

### 2.2 A fact is found once

Each kind of fact has one finder. Two rules never look for the same thing. Host
reach is worked out once from the manifest, and every rule uses that answer.

### 2.3 Three areas, each with its own question

| Area | Question | Sources a rule in this area may cite |
|---|---|---|
| Security | Does the code match a known attack method? | MITRE ATT&CK technique pages. **Proposed, not accepted:** a peer-reviewed study for a method (§2.8) |
| Privacy | Does what it reads or sends match its store page and privacy policy? | Chrome Web Store Program Policies: Privacy Policy, Limited Use, Disclosure Requirements, Listing Requirements. The store page itself |
| Governance | Does it follow Chrome's policy and the terms of the sites it runs on? | Chrome Web Store Program Policies. A site's own published terms |

### 2.4 Three answers

| Answer | Privacy and Governance | Security | What is recorded | Strongest result |
|---|---|---|---|---|
| Matches | The behavior is within what the store page, the policy or the terms allow | No known method is shown | A note, or nothing | Note |
| Contradicts, with proof | A located fact conflicts with text that was read. Both sides are attached | Every step of a known method is a located fact | A finding, graded by its evidence (§2.5) | By §2.5 |
| Can't tell | One side is missing, or cannot be proven from code | Some steps are present. The rest cannot be proven from code | A note that names what is missing, or a coverage gap | Note. Never Block |

"Can't tell" can lead to Needs review in one way only: through the coverage row
(R5) of the decision table, when required coverage is missing. It never raises a
finding.

### 2.5 What evidence allows Note, Needs review or Block

| Evidence | Example | Default result | What can raise it | What it can never give |
|---|---|---|---|---|
| A declared fact: a manifest line or a store-page field | Holds webRequest. Reaches a site | Note | Needs review, by a recorded grant that names the fact, its source and the code check that will end the grant. Two declared facts together are still a declared fact | Block |
| One pattern in code | A cookie read. A key listener | Note | Needs review, when the rule has an opened source and its harmless twin does not match. When the twin also matches, it stays a note (§2.6). Block, only for an act the source forbids outright, by a recorded grant (§2.6) | Block from a severity label |
| Two facts close together in one script, with no trace | A password read near a send | Needs review | Nothing. Nearness is not flow (ADR 0006). Only a traced flow goes higher | Block |
| A traced flow from a read to a send | A cookie value passed into a request | Needs review. **Proposed, not accepted:** a note, when the data is ordinary page data and the read store page declares it | Block, when the data is a password or typed keys and the read store page does not declare that data type. Or by a recorded grant | Nothing barred |
| Seen in real traffic (a later network check) | A request that carries the data | By its claim | Block | Nothing barred |
| Could not be checked | A file too large to scan. A store page that could not be read | A coverage gap | Needs review, through row R5 only | Block, or any finding |

A store page is the developer's own statement. It never clears a flow of
cookies, the clipboard, request contents or anything a person types.

This sits on top of the grading table of policy 3 (ADR 0006), which does not
change. The table above is the outer limit for a rule. A rule's claim may be
given high or critical impact only when the table above allows the result that
impact would produce.

What this ADR adds is four limits on grants:

- No grant may give Block from a declared fact alone. This is ADR 0005 §2.1.
- A grant of Block from a pattern names its rules by id, never by a severity
  label.
- No grant gives Block from nearness. Two facts close together give Needs review
  at most.
- Each grant is a row in the register with its owner, its date, its fixture pair
  and its replay result.

### 2.6 The twin test

Every rule has a bad example and a harmless twin. The twin is code a careful
developer would ship that looks as close as possible to the bad example.

- If the twin produces the same evidence as the bad example, the evidence can't
  tell them apart. A rule that rests on one pattern is then a note. Two facts
  close together are then Needs review at most (§2.5).
- A rule may Block in two cases only. Either no harmless twin we can write
  produces its evidence. Or the official source forbids the act itself, whatever
  the intent, and the pattern shows the act.
- Both examples are fixtures in the test suite. A code rule's pair runs on real
  Semgrep. A rulepack or gate rule's pair is a crafted manifest or signal pack.
- The pair is written before the rule is changed. It first records what the rule
  does today, even where that is not what the standard allows. A change to the
  rule then fails the suite until the row changes in the same commit.

Two rules pass the second case today: a script tag with a written-out outside
address, and decoded text run as code. Chrome's policy forbids both acts
outright.

### 2.7 What static analysis can prove

| Static analysis can prove | It cannot prove |
|---|---|
| A call or pattern exists, and in which file and line | That the code ever runs |
| A value is passed from a read into a send, inside one function | A flow across functions, files, bundles or messages |
| What the manifest asks for and where scripts run | Which sites the user visits |
| What the store page declares, when it was read | That the declaration is true |
| A written-out address | An address built at run time, or who answers there |

Each rule's row marks which side its evidence is on. Anything on the right side
is "can't tell" until a network check exists. A network check would be a new
analyzer. It enters by ADR 0005 §3 and ADR 0007 §15: through an adapter we own,
report-only first.

### 2.8 Sources

- Every rule cites at least one opened source: the link, the section name and
  the date it was read.
- Accepted kinds of source: Chrome's published policies and developer
  documentation, MITRE ATT&CK technique pages, and a site's own published terms.
  A rule may also cite an owner decision, marked as one.
- **Proposed, not accepted:** a peer-reviewed study as a source for a method. No
  rule cites one today.
- A source we could not open is not a source, and the rule stays a note. A rule
  that gives more than a note today without an opened source goes on the dated
  exception list (§2.9) until its change lands.
- Each source is read again every six months, and whenever Google announces a
  policy change. The register keeps the last date.
- A protected-service entry also carries the site, the clause, the date and who
  opened the page.
- We do not copy third-party rule sets, the rules of Semgrep's registry, or code
  from a GPL, AGPL or unlicensed project. ADR 0005 §3 lists what is cleared.

### 2.9 The register

The register is one file, [`docs/rules/register.yaml`](../rules/register.yaml),
with one row per rule id. Only a test reads it. A row holds:

- the id, the kind (fact finder or question) and the area;
- the question it asks;
- the source link, section and date read;
- where the rule text comes from: the project and its licence, until our own
  version replaces it;
- the kind of evidence, what static analysis proves, and what needs a network
  check;
- the result it gives today, the strongest result this standard allows, and any
  grants;
- the paths of its fixtures;
- its readers: every gate list, signal, word search, label and test that names
  or matches it, and the claim it reaches in each area (§2.17);
- its status (trial or live) and the versions it changed in.

A test fails when any of these is true:

- a rule in a rule file or a rulepack has no row;
- a row has a result above Note and no opened source, and is not on the dated
  exception list;
- a live rule has no fixture pair;
- an id on the retired list is used again;
- a row's list of readers differs from what the code does (§2.17);
- only the leftover rule holds a rule, and its row does not say so;
- a rule has critical severity, its row does not allow Block, and it is not on
  the dated exception list;
- a gate list, a label or a test names a rule id that is retired or unknown;
- a row's result is above what §2.5 allows for its evidence, and the row is not
  on the dated exception list;
- an exception does not say what change would end it, or its review date has
  passed;
- the exception list gains an entry after the day the test is added.

The dated exception list is
[`docs/rules/exceptions.yaml`](../rules/exceptions.yaml). It holds the results
that are above what §2.5 or §2.8 allows today, each with the change that would
end it and a review date. Those changes are proposed, not accepted. An entry
leaves the list when its change is approved and merges. Nothing is added without
an owner decision.

### 2.10 Adding a rule

1. Write the row: question, source, evidence and both examples.
2. Add the fixture pair. Both must behave as the row says on real Semgrep.
3. The rule starts on trial. It is recorded and shown as a note at most, and no
   verdict reads it. It gets an id that was never used. A code rule on trial has
   warning severity, and its id and message set no keyword signal, so the
   leftover rule grades it a note. Its row names the area where that note lands
   (§2.17).
   A data-flow rule on trial is kept apart from the findings altogether: it has a
   rule file and a Semgrep run of its own (`core/analyzers/trial_run.py`), and what
   it matches is noted with the scan and graded nowhere.
4. Run it on the frozen sets. The run must also show that the rule adds no
   unfinished file (§2.15). For a Semgrep rule this is a live run that needs the
   owner's yes.
5. Promotion is its own change. It carries a before and after report (ADR 0003
   amendment 1), a `DECISION_VERSION` bump, and a new policy version when the
   policy data changes (ADR 0006 §9).

A new rule never starts above Note.

### 2.11 Changing a rule

- One rule per change.
- A change to pattern text is a new revision in the register, and follows the
  same five steps.
- A repaired rule that did not match before counts as a new rule: new id, trial
  first.
- A change that can only make results stricter may go first. A change that
  loosens goes alone, as its own commit. While an Allow-path review is open, it
  may merge only when its report shows that no saved scan and no crafted harmful
  sample moves to Allow because of it, and when the owner has not named it as
  waiting for that review.
- A rewrite and a changed result are two commits. The first writes the rule
  again from an opened source and keeps its result. The second changes the
  result.
- The rule's two tests exist before the change (§2.6). The change updates their
  expected result in the same commit.
- Each change names the areas it may move, and reports the level of each area
  before and after (§2.17).
- A rename is a removal plus a new rule: the old id is retired (§2.12), and the
  new id is added (§2.10).

### 2.12 Removing a rule

- Reasons to remove a rule: it never matches; it has no opened source; its twin
  cannot be told from its bad example and the fact has no other use; or it
  repeats another rule.
- A removed rule is deleted whole: its rule text, every list or table that names
  it, its report label and its tests. It is not switched off, and it is not kept
  as a hidden note. Only its id stays, on the retired list, and that id is never
  used again.
- Retired ids live in `governance/retired_evidence.py`: one list for rulepack
  rules and one for code rules. A Semgrep finding carries its id with a path
  prefix, so the code list matches the end of the id.
- Each removal shows its results before and after: the matches of that rule, and
  every saved scan whose verdict or deciding row moves.
- Before a rule is removed, its row lists every reader. The removal says, area
  by area, what changes when the rule is gone (§2.17).
- A removed idea that is worth having comes back as a new rule. It gets a new
  id, its own opened source and its two tests, and it starts on trial (§2.10).
- If the pattern came from the original open-source base, `docs/NOTICE` is
  updated in the same change.
- A saved report can still hold a finding from a removed rule. The retired list
  makes the replay and the served report leave that finding out.

### 2.13 No AI decides

- The rules, the register and the policy are fixed data under version control.
- No model output is an input to a fact, an answer, a grant or a verdict.
- A model may help write a rule or an explanation. A person reviews it, and it
  goes through §2.10 like any other rule.
- The verifier (ADR 0007 §10) must be able to work out every verdict again from
  the recorded findings and the policy alone.

### 2.14 Organization packs

**Proposed, not accepted.** Public scans do not work this way today.

- A public scan runs only rules whose source is public.
- An organization's own rules live in an organization pack. Its source is that
  organization's policy, and it decides only that organization's verdicts.

### 2.15 Unfinished files

A file the scanner did not finish is "can't tell" for every rule, on that file.

- It gives a coverage gap, never a finding and never a clean result. The
  strongest result is Needs review, through row R5.
- Findings already made in that file still count. Coverage never hides a
  violation (ADR 0007 §11).
- A before and after comparison counts a scan only when its list of unfinished
  files is the same on both sides. A scan whose list differs is run again. If it
  still differs, the change made a file unfinished, and the report says so.
- A live run is made on a quiet machine. It records the unfinished files and the
  reason for each, per package. Each series of live runs starts with two runs of
  the unchanged rule file, to measure how much two runs differ.
- A new or changed rule may add no unfinished file on the frozen sets. A rule
  that causes a timeout is fixed before it goes live.
- The record names the rule that timed out, where Semgrep reports it.
- An outside tool reports its own unfinished files in the same way.
- Changing a time limit, or how many Semgrep runs go side by side, is engine
  work like ADR 0007 step I3. Each such change is its own verdict change, with
  its own before and after record.

### 2.16 Adding an outside tool

An outside tool finds facts. It never grades a finding and never decides a
verdict (ADR 0007 §6).

- Tools come after the rule cleanup.
- One tool at a time. The next tool starts after the first one's trial report is
  read.
- Clearance first. ADR 0005 §3 lists the tools cleared for a trial. Any other
  tool needs a recorded decision on its licence and on how it runs.
- Offline trial. The tool runs on the saved packages, outside the product. Its
  report gives what it adds beyond our rules and its false positives on a
  hand-reviewed sample. It also gives time and memory per package, unfinished
  packages, and upkeep.
- Trial inside the scan. The tool runs through an adapter we own. Its findings
  are stored and marked trial, shown as notes at most, and read by no verdict
  (ADR 0006 §11).
- Promotion. One fact at a time enters the register like any other rule (§2.10).
  It needs its fixture pair, its source and a verdict diff.

These limits also hold:

- The adapter sets the method and the grade. The tool's own severity has no
  effect (ADR 0007 §6).
- The tool's version and its data are pinned. The data is read from a local
  copy, so a scan makes no network call for it.
- A tool that runs code from the package it inspects waits until workers are
  enforced (ADR 0007 §12, step I10).
- Rule sets and data under GPL or non-commercial terms are not cleared (ADR 0005
  §3). This ADR adds share-alike data, such as filter lists.
- We run only our own Semgrep rules. Semgrep's registry rules are licensed for
  internal use, not for a service offered to others.

### 2.17 No surprise between areas

One match can reach more than one area. The gates share lists, signals and word
searches, and any match that no gate names is counted in Security.

- Every rule's row lists its readers (§2.9). A test builds the same list from
  the code.
- Each change names the areas it may move. A change that names none may move
  none.
- Each before and after report shows the level of each area, for every saved
  scan and fixture. It also shows which shared signals changed.
- When an area that was not named moves, the change stops and is reported.
- A rule never leaves a gate list alone. In the same commit it lands on another
  list or gets a claim of its own. A removal (§2.12) is the exception: the rule
  leaves every list at once.
- A word search over finding text reads every rule. While one exists, a change
  that adds, removes or rewords a finding lists every scan whose word-search
  result changes.
- A rename is a removal plus a new rule.
- A fact that several rules read has one finder (§2.2). A change to one reader's
  list leaves the other readers' lists alone.

## 3. What this ADR does not change

- The rows and the grading of the decision table (ADR 0006, policy 3).
- The typed pipeline (ADR 0007).
- The tools cleared in ADR 0005 §3.
- Any verdict. Each change arrives as its own step.

## 4. Grants that exist today

The policy and the gates already hold these grants. Each one is a register row
that the owner confirms, changes or withdraws. This work is in progress, and each
listed rule is reviewed one at a time.

**The last column is proposed, not accepted.** No row of it takes effect until
the owner approves that change.

| Grant today | Evidence behind it | Proposed, not accepted |
|---|---|---|
| A critical-severity match blocks | One pattern, picked by a severity label | Only a rule whose row allows Block keeps critical severity. The rest are reviewed one by one. A password value read gives Needs review, as a dated exception (§2.9) |
| `submit_intercept` and `password_input_hooks` block | One pattern | Needs review, as a dated exception (§2.9) |
| Remote or decoded code blocks | One pattern | Kept for the two rules that show the act |
| A secret read near a send blocks. Typed keys near a send block | Two matches within a fixed window | Needs review. Two facts close together never block |
| A clipboard read, a cookie read or a payment word, listed as dangerous by itself, blocks when a second signal agrees | One pattern | Withdrawn. The payment rule gives Needs review, as a dated exception (§2.9) |
| A restricted permission with matching code blocks | A word search over finding text | Needs review. The word search is replaced by API facts, and an API call alone does not block |
| A restricted permission with an open external connection blocks | Two manifest lines | Needs review, by grant |
| Reach on a protected site with any way to act blocks | Manifest lines | Needs review, by grant |
| A rulepack block rule blocks from a declaration | Manifest lines | A block rule needs a code pattern |
| Declared facts that get Needs review | Manifest or store-page lines | Kept as recorded grants, each with its source and the code check that ends it. When that check counts, the fact is a note |

## 5. Costs

- One register row per rule, each with its list of readers, and two fixtures for
  each rule that stays.
- Each change to a Semgrep rule file needs a live run, and each live run needs
  the owner's yes, a quiet machine and two baseline runs first.
- **Proposed, not accepted (§4):** some blocks become reviews when their harmless
  twin matches. Each such change would be shown before it merges, with every scan
  that moves.
- Each before and after report shows three levels per scan, not one verdict.
- A rule cannot be added in a hurry any more. That is the point.
- Each outside tool brings a runtime and a data set to keep current.

## 6. What the public repo holds

- The repo holds this ADR, the register rows of live rules with their sources,
  the tests of each live rule, the dated exception list and the retired ids. A
  row's list of readers restates lists that the public code already holds.
- A register row says what a rule matches.
- A public test shows a bad example that fires and its harmless twin.
- Samples, extension names, results for one extension and before and after lists
  stay private. A pull request carries counts.
- A rule idea gets its register row when the rule ships, not before.
- The retired lists hold ids only.
