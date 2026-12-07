# b2clogin.com is no longer a protected service (December 2026)

ScoringEngine `2.4.9`, protected-services data `1.0.1`.

`b2clogin.com` is the shared Azure AD B2C sign-in domain. Many unrelated products
sign users in through a tenant under it, so an extension with access to it and a
content script met the visa-portal automation rule and could be blocked without
touching a visa portal. It was on the list because the visa portals sign in
through one tenant there.

It is removed from `protected_service_domains`. The visa portals themselves
(`usvisascheduling.com`, `ustraveldocs.com`, `cgi-federal.com`) stay, and every
known visa-slot extension requests one of those directly.

## Verdict diff: 96 saved packages, offline

| Verdict | Before | After |
|---|---:|---:|
| BLOCK | 26 | 26 |
| NEEDS_REVIEW | 65 | 65 |
| ALLOW | 5 | 5 |

No verdict, score or gate changes. In this cohort the domain only ever appears
together with a visa portal.
