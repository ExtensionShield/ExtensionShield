# activeTab no longer counted as capture (December 2026)

Second factor correction, under ScoringEngine `2.4.0`. No gate, threshold or
weight changes.

## Change

CaptureSignals treated `activeTab` as a capture permission alongside `tabCapture`
and `desktopCapture`. Any extension with `activeTab` and no screenshot wording in
its name got 0.3 severity as "covert capture capability", and 0.6 with broad host
access. `activeTab` only grants temporary access to the tab the user clicked on.
The gates already ignored it.

`activeTab` is removed from the list. `tabCapture`, `desktopCapture` and screenshot
code found by the analyzer are scored as before.

## Verdict diff: 96 saved packages, offline

23 of the 96 request `activeTab`; 3 of those also request a real capture
permission.

| Verdict | Before | After |
|---|---:|---:|
| BLOCK | 26 | 26 |
| NEEDS_REVIEW | 67 | 67 |
| ALLOW | 3 | 3 |

No verdict or gate changes. The privacy score rises on 23 packages (by 5 points on 13, 10 on 6, and 1 or 2 on 4).
The overall score rises on 9, by 1 point on 2 and 2 points on 7; the rest are held
at the coverage cap. Before is the branch with the MV3 CSP correction.
