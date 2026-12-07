# ChromeStats: supported fields only, tied to the scanned version (December 2026)

ScoringEngine `2.4.6`. No gate, threshold or weight changes. No provider request
was made for this change; tests use mock responses.

## What was wrong

1. Five of the six ChromeStats checks read fields the detail response does not
   carry: install trends, rating history and "fake review probability", developer
   account age and removed extensions, installs by country, and similar
   extensions. On a real response they always found nothing and added zero. The
   country check also treated installs from two named countries or an unknown
   country as risk.
2. The provider assesses the version it last saw. That version was never compared
   with the version that was scanned, and the factor's confidence was a fixed 0.8.

## Change

- The five checks are removed. The factor scores only the provider's own risk
  assessment (`risk`: impact, likelihood and their reasons), as before.
- The analysis records `provider_version`, `scanned_version`, `version_match` and
  the provider's `asOfDate`.
- Confidence is 0.8 when the two versions are the same, 0.6 when either is
  unknown, and 0.4 when they differ, which also adds the flag
  `chromestats_other_version`. Severity does not depend on the version.
- Signal packs saved earlier still load; their version is unknown, so 0.6.

"Fields the response carries" means the fields the store-details downloader in
this repository maps from that same response. No public field reference for the
endpoint was found.

## Verdict diff: 96 saved packages, offline

| Verdict | Before | After |
|---|---:|---:|
| BLOCK | 26 | 26 |
| NEEDS_REVIEW | 65 | 65 |
| ALLOW | 5 | 5 |

No verdict, gate or score changes: ChromeStats does not run offline. On store
scans the removed checks contributed zero, so the only movement comes from the
confidence: lower when the scanned version is not the one the provider assessed.
