# Each SAST rule counts once in the score (December 2026)

ScoringEngine `2.4.16`.

## What was wrong

The SAST factor summed a weight for every finding: every file and line a rule
matched. That number follows the amount of code in the package. A large bundle
repeats the same harmless pattern (a `document.cookie` read, a bundler's
`new Function("return this")`) dozens of times, and the factor saturated.

In the trial that read every packaged script, six packages of the benign set
fell below the block threshold on score alone ("Security score 20/100
critically low"), with no gate behind the block.

## Change

`normalize_sast` adds each rule's severity weight once per package, however
many places it matched. The finding counts are still reported
(`severity_breakdown`, `deduped_findings`), with the new `rules_counted`.

Gates are not affected: CRITICAL_SAST and PURPOSE_MISMATCH read the findings,
not this score.

## Verdict diff, offline

| Set | BLOCK | NEEDS_REVIEW | ALLOW |
|---|---|---|---|
| Benign, 60 | 0 → 0 | 59 → 59 | 0 → 0 |
| Saved cohort, 96 | 16 → 15 | 75 → 76 | 5 → 5 |

Scores rose on 9 cohort packages (at most +11) and 7 benign packages (at most
+12). None fell.

The one cohort package that left BLOCK was blocked on score alone (42 → 49),
with no blocking gate. Its findings, checked by hand: the same five WARNING
rules (base64, canvas, cookie read, DOM observer) and one ERROR rule
(`new Function`) repeated across three bundled scripts. It stays NEEDS_REVIEW
for its restricted permission and its other review reasons. The practice
rule-table model already said NEEDS_REVIEW for it; the two models now agree on
all 96.

## Limit

A package that repeats one risky pattern many times scores like one that has it
once. A pattern that is dangerous on its own belongs in a gate, not in a count.
