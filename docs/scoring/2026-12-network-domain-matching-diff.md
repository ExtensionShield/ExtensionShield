# Known domains matched by host (December 2026)

Fifth factor correction. ScoringEngine `2.4.3`. No gate, threshold or weight
changes.

## Change

NetworkExfil sorted each contacted domain into known CDN (0.1), analytics (0.6) or
unknown (0.5) with a substring test, so `cdn.jsdelivr.net.example.org` and
`example.org/cdn.jsdelivr.net/x.js` were treated as the trusted CDN, and
`notmixpanel.com` as analytics. A domain now matches only when its host is the
listed domain or a subdomain of it. The host is read from a bare domain,
`host:port` or a full URL. The reported pattern list keeps a stable order.

## Verdict diff: 96 saved packages, offline

| Verdict | Before | After |
|---|---:|---:|
| BLOCK | 26 | 26 |
| NEEDS_REVIEW | 65 | 65 |
| ALLOW | 5 | 5 |

No verdict, gate or score changes. The factor only runs when a scan has network
analysis results, and no scan in this cohort does, so the effect is covered by
unit tests.

## Left for a separate change

The travel-document rule (ToSViolations and its gate) also finds its protected
domains with a substring test. It decides a BLOCK, so it gets its own change and
its own diff.
