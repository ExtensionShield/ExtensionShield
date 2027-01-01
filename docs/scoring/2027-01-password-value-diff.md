# The value of a password field passed to a request gives Needs review (January 2027)

The decision table and the gates do not change. ScoringEngine stays `2.4.20` and the
inventory version stays `7`. The decision version is `2.16.0`.

## Change

- The data-flow rule for the value of a password field counts. It was on trial and
  is now `flow.password_value.sent_to_network`, in a rule file of its own,
  `config/password_flow_semgrep_rules.yaml`.
- It matches code that reads the value of a password field, found by its type, its
  autocomplete word, its name or its id, and passes it to a network request or into
  the address of the page, in one function.
- A match is read as the matches of the other data-flow rules are: it supports the
  claim that page data is sent out, which gives Needs review at most. It gives no
  Block and makes no result milder. The rule matches a sign-in form of the
  extension itself too.
- The rule has a Semgrep call of its own, after the other data-flow rules, over the
  scripts that hold one of its words and the names that its patterns read. A script
  without them counts as read by the rule. How the call ended is kept with the scan.
  A call that fails or does not finish a script changes nothing else in the scan.
- A saved report holds no match of the rule and opens as before.

## After

The saved scans and the crafted test packages, decided by the old and the new code
from the same Semgrep answers of one live run, and older saved reports opened with
both:

| | Decided | Verdicts moved |
|---|---:|---:|
| Saved scans | 230 | 0 |
| Crafted test packages | 63 | 0 |
| Older saved reports | 230 | 0 |

Earlier records counted 264 saved scans. 34 of them are left out from now on.

The rule matches in four of the saved scans and in nine of the crafted test packages.
Each of them was Block or Needs review before and is the same after. Of ten more
packages written for this change, three go from Allow to Needs review: one passes
the value of a password field to a request, and two have a sign-in form of their own.
No other verdict changes. A report with a match lists it, and in six of the crafted
test packages the match adds a reason.
