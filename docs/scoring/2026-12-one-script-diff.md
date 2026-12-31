# Two critical rules count for Security with one script too (December 2026)

No rule text and no table changes. ScoringEngine stays `2.4.20` and the inventory
version stays `7`. The decision version is `2.15.0`.

## Change

- The gate for critical matches used to need two scripts. In a package with one
  script it now counts two rules: `c2.exfiltration.decoded_code_execution`, which
  runs decoded text, and `c2.exfiltration.dynamic_script_loading`, which loads a
  script from another address.
- Both already gave Block through Governance. Now Security says Block too.
- The two are named in a list. A saved report keeps the severity its matches had,
  and the list keeps an older severity from deciding.

## After

The saved scans and the crafted test packages, decided by the old and the new code
from the same Semgrep answers of one live run, and older saved reports opened with
both:

| | Decided | Verdicts moved |
|---|---:|---:|
| Saved scans | 264 | 0 |
| Crafted test packages | 63 | 0 |
| Older saved reports | 264 | 0 |

In two of the saved scans, a Block before and after, Security goes from Needs review
to Block. Everything else stays the same, except the decision version.
