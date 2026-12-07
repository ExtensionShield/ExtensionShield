# MV3 missing-CSP penalty removed (December 2026)

First of the factor corrections. ScoringEngine goes to `2.4.0`; `DECISION_VERSION`
stays `2.2.5`. No gate, threshold or weight changes.

## Change

The Manifest factor added 0.3 severity whenever `content_security_policy` was
absent. An MV3 extension without the key runs under the browser default
(`script-src 'self'; object-src 'self'`), and MV3 does not let an extension loosen
that for its pages, so leaving the key out is the safe case. It is now scored the
same as declaring the default. MV2 without the key is still penalised, as is a
manifest whose version is missing or not an integer.

The factor details gain `csp_source`: `manifest`, `mv3_default` or `missing`.

## Verdict diff: 96 saved packages, offline

67 of the 96 are MV3 without the key.

| Verdict | Before | After |
|---|---:|---:|
| BLOCK | 26 | 26 |
| NEEDS_REVIEW | 67 | 67 |
| ALLOW | 3 | 3 |

No verdict changes. The overall score rises on 33 packages, by 1 point on 15 and
2 points on 18. The other 34 affected packages show no change because their
overall score is held at the coverage cap or the change rounds away.

## Stored reports

A stored report is current only when its scoring version matches the engine, so
reports scored at `2.3.2` are out of date after this change. The remaining factor
corrections are meant to land under the same `2.4.0` so that happens once.
