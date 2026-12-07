# Update age no longer counted twice (December 2026)

Fourth factor correction. ScoringEngine `2.4.2`. No gate, threshold or weight
changes.

## Change

Governance/Consistency flags a benign claim (theme, color, font, wallpaper, new
tab) with "risky behavior", worth 0.6 severity. "Risky" was any security factor
above 0.5, and that included Maintenance, which is 0.6 after 180 days without an
update and 0.8 after a year. A theme that had not been updated for six months was
scored as a purpose mismatch, on top of the Maintenance penalty it already had.
A rating below 2.0 with other listing issues could do the same through Webstore.

Consistency now looks only at SAST, Obfuscation and Manifest on the security side.
The privacy side is unchanged. Update age and rating are still scored in their own
factors.

## Verdict diff: 96 saved packages, offline

| Verdict | Before | After |
|---|---:|---:|
| BLOCK | 26 | 26 |
| NEEDS_REVIEW | 65 | 65 |
| ALLOW | 5 | 5 |

No verdict, gate or score changes. Offline runs have no listing, so no package has
an update date and the defect cannot show here. The unit tests cover it: a stale
theme no longer gets the mismatch, and a theme with critical code findings or high
privacy risk still does.
