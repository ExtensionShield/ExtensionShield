# Install count no longer discounts obfuscation (December 2026)

Sixth factor correction. ScoringEngine `2.4.4`. No gate, threshold or weight
changes.

## Change

The Obfuscation factor multiplied its confidence by 0.7 at 100,000 installs and by
0.6 at 1,000,000. Confidence scales a factor's weight inside the Security layer,
so the same obfuscated code counted for less in a popular extension. Install count
says nothing about what a version's code does, and a popular extension that is
sold or compromised is the case where obfuscation matters most.

The discount is removed. Confidence is 0.9 when files were analyzed and 0.5 when
none were.

The effect runs both ways. With obfuscated code, a popular extension's Security
score goes down. With no obfuscated code, the clean Obfuscation factor now carries
its full weight, so a popular extension's Security score can go up slightly.

## Verdict diff: 96 saved packages, offline

| Verdict | Before | After |
|---|---:|---:|
| BLOCK | 26 | 26 |
| NEEDS_REVIEW | 65 | 65 |
| ALLOW | 5 | 5 |

No verdict or gate changes. One package's Security score falls by 8 and its
overall score by 3. Offline runs have no listing, so few packages carry an install
count; store scans will show more movement.
