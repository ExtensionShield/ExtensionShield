# Protected-service domains matched as hosts (December 2026)

ScoringEngine `2.4.7`. No threshold or weight changes. The rule itself, its
domain lists and its BLOCK are unchanged; only how a listed domain is recognised.

## What was wrong

The travel-document rule looks for protected portal domains and known third-party
processor domains in host permissions, content-script matches,
`externally_connectable`, network domains and code findings. Every one of those
checks was a substring test, in six places: the TOS_VIOLATION gate, the
ToSViolations factor, the protected-service detector behind the rulepack, and
three compliance notes in the report.

So `notusvisascheduling.com`, `usvisascheduling.com.example.org` and
`example.org/usvisascheduling.com/` all counted as the protected portal, and an
unrelated extension could be blocked for it. The same test could also miss
nothing, so no real case is lost by tightening it.

## Change

One helper, `protected_services.domains_in`, used in all six places. A listed
domain matches when it is the host or the end of a subdomain. It does not match
inside a longer name, when more host follows it, in a URL path, or as URL
userinfo.

## Verdict diff: 96 saved packages, offline

| Verdict | Before | After |
|---|---:|---:|
| BLOCK | 26 | 26 |
| NEEDS_REVIEW | 65 | 65 |
| ALLOW | 5 | 5 |

No verdict or gate changes. Seven packages name a protected portal in their
manifest; all seven name the real host and match before and after. No manifest in
the cohort contains a lookalike. One package's score differs by 3 between the two
runs; that is the package whose offline code scan is unstable (see the nested
archives record), not this change.

## Noted, not changed

`b2clogin.com` is on the protected list as the sign-in host of the visa portals.
It is also the general Azure AD B2C sign-in domain used by many unrelated
services, so an extension with access to it and a content script meets this
rule's conditions. In the cohort it only ever appears together with the visa
portal. Narrowing it needs the tenant names the portals use and is left for a
separate change.
