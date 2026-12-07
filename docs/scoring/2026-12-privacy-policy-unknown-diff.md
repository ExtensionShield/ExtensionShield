# Privacy policy: unknown is no longer missing (December 2026)

Third factor correction, under ScoringEngine `2.4.0`. This one changes verdicts.
No threshold or weight changes.

## What was wrong

1. `has_privacy_policy` was a yes/no that defaulted to no. An upload has no store
   listing, so every upload was scored as "no privacy policy".
2. For store scans the value was "the Privacy section has any text". That section
   is present on every listing, so the value was yes whether or not the developer
   links a policy.
3. The scraper kept the section text and dropped the link target, so the policy
   address was never recorded.

## Change

- The scraper records the policy link as `privacy_policy_url`.
- `has_privacy_policy` has three states. Yes: a policy link is recorded. No: the
  Privacy section was read and does not mention a policy. Unknown: no listing, an
  unreadable section, or an older saved listing whose text mentions a policy but
  whose link was not kept.
- Only No counts as a finding in DisclosureAlignment, the SENSITIVE_EXFIL warning,
  the governance signal and the scorecard. Unknown adds nothing and lowers the
  DisclosureAlignment confidence from 0.85 to 0.4.
- The report label and the listing summary use the same three states.

## Verdict diff: 96 saved packages, offline

All 96 run without a listing, so the policy is unknown for every one of them.
Before is the branch with the first two corrections.

| Verdict | Before | After |
|---|---:|---:|
| BLOCK | 26 | 26 |
| NEEDS_REVIEW | 67 | 65 |
| ALLOW | 3 | 5 |

- The SENSITIVE_EXFIL warning no longer fires on 31 packages. On 29 of them
  another gate or a coverage reason still decides, so the verdict is the same.
- Two packages move from NEEDS_REVIEW to ALLOW. Both are copies of one two-file
  test fixture: `storage` plus a content script on all sites, all code analyzed,
  no findings. They were in review only because "broad host access" and "no
  privacy policy" made two reasons. Score 86 to 95.
- Overall score rises on 37 packages, by 3 to 10 points. Governance rises on 63,
  privacy on 31.
- Every remaining review still has a gate or a coverage reason.

The practice models agree with the current model on all 96 after the change.

## Not measured here

Store scans. A listing that links no policy is now a No where it used to be a Yes,
which can add the SENSITIVE_EXFIL warning to a store extension that has sensitive
permissions or broad host access. The saved cohort has no listings, so that
direction is not in the table above. The link extraction was checked against two
live listing pages.
