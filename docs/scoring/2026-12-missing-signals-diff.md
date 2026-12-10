# Missing signals leave the score (December 2026)

ScoringEngine `2.4.8`. No gate, threshold or weight changes.

## What was wrong

A layer score is `100 x (1 - sum(w c s) / sum(w c))`. A factor with nothing to
measure reported severity 0 with some confidence, so it sat in the denominator as
a clean result and diluted the factors that did find something. The less a scan
could see, the better the score:

| Factor | When it had nothing to measure | Counted as |
|---|---|---|
| NetworkExfil (35% of Privacy) | no network analysis | clean, confidence 0.5 |
| Obfuscation | no files analyzed | clean, confidence 0.5 |
| Maintenance | no update date | clean, confidence 0.3 |
| DisclosureAlignment | privacy policy unknown | clean, confidence 0.4 |
| Webstore | no rating and no install count | severity 0.1, confidence 0.3 |

Maintenance also gave a recently updated extension 0.1 severity, so having a date
at all scored worse than having none.

## Change

- A factor with nothing to measure carries the flag `signal_unavailable` and is
  left out of both sums of its layer score. ChromeStats already carried the flag
  when disabled. The factor is still reported, with its details.
- Webstore with no listing data is unavailable rather than a 0.1 penalty.
- An update within 90 days is severity 0.
- Confidence values are unchanged, so the overall confidence and the
  low-confidence rule behave as before. Whether a scan saw enough to allow stays
  with the coverage rules.

The practice models use the same rule.

## Verdict diff: 96 saved packages, offline

| Verdict | Before | After |
|---|---:|---:|
| BLOCK | 26 | 26 |
| NEEDS_REVIEW | 65 | 65 |
| ALLOW | 5 | 5 |

No verdict or gate changes. Scores move as intended:

| Score | Packages changed | Down | Up | Range | Mean |
|---|---:|---:|---:|---|---:|
| Overall | 39 | 38 | 1 | -6 to +2 | -1.0 |
| Security | 82 | 49 | 33 | -7 to +5 | -1.0 |
| Privacy | 63 | 63 | 0 | -17 to 0 | -4.5 |
| Governance | 4 | 4 | 0 | -2 to 0 | -0.1 |

Privacy falls most because the unmeasured NetworkExfil factor no longer pads it.
Security rises where the only change is losing the "no listing" penalty. The
overall score moves less than the layers because many packages sit at the
coverage cap.

Offline runs have no listing and no network analysis, so this cohort shows the
largest effect the change can have. A store scan with a full listing is affected
only through NetworkExfil.

## Not changed

A SAST scan that did not run keeps its 0.6 confidence in the layer score. That
case is already held by the coverage cap and a review reason.
