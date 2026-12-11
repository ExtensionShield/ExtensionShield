# ExtensionShield public frontend (`web/`)

A Next.js App Router app that will render ExtensionShield's public editorial
pages, with headless Drupal as the editorial system. This directory is a
**local pilot**: one existing guide and a homepage preview. It changes nothing
in production. The Vite scanner (`frontend/`), FastAPI (`src/`), Supabase and
production routing are untouched, and every public URL keeps being served by
the current site until a route group is explicitly approved for cutover.

## Status of this pilot

| Item | Status |
| --- | --- |
| One existing guide at its current URL (`/guides/audit-crx-zip-before-release`) | Done, from an approved fixture |
| Homepage preview with evidence-to-verdict visual and reduced-motion version | Done, `noindex`, not routed |
| Lint, type check, unit tests, `next build`, `next start` + raw-HTML check | Pass (see Results) |
| Drupal editorial workflow (writer, reviewer, publisher on a real Drupal) | **Pending**: no Drupal environment yet |
| Drupal content adapter | **Pending**: `CONTENT_SOURCE=drupal` fails loudly on purpose |
| Publish webhook and on-demand revalidation | **Pending** |
| Hosting (separate Railway Node service is the default candidate) | **Pending** approval |
| Railway watch paths for the scanner service | **Pending**: must be proven on a nonproduction service before merge |
| Production routing (Cloudflare) | **Not in scope**; needs separate approval |

## Local setup

Requires Node 22 (`.nvmrc`).

```bash
cd web
npm ci
npm run dev            # http://localhost:3000 (development mode)

# Production-mode check (what the acceptance gate uses):
npm run lint && npm run typecheck && npm test
npm run build
npx next start -p 3100 &
BASE=http://localhost:3100 npm run check:html
```

Set `NEXT_TELEMETRY_DISABLED=1` to turn off Next.js telemetry locally.

`npm run fixture:export` regenerates the guide fixture from the content that is
already published in `frontend/src/data/articles`. It only exports slugs in its
`APPROVED` list that also appear in the live `frontend/public/sitemap.xml`, so
unpublished or embargoed material cannot enter the fixture.
`node scripts/export-fixture.mjs --check` fails if the fixture has drifted from
the published source.

## High-level design

```mermaid
flowchart LR
    W["Writer → Reviewer → Publisher"] --> D["Protected Drupal<br/>Content, taxonomy, revisions"]
    D -->|"Approved content through a read-only interface"| N["Next.js public frontend<br/>Homepage, guides, research"]
    D -.->|"Verified publish event refreshes affected pages"| N

    U["Readers at extensionshield.com"] --> C["Cloudflare"]
    C -->|"Approved migrated paths"| N
    C -->|"Scanner and remaining paths"| V["Existing Vite frontend"]
    V --> A["FastAPI on Railway"]
    A --> S["Supabase"]

    X["Later: Next.js scanner UI"] --> A
```

| System | Owns | Does not own |
| --- | --- | --- |
| Drupal | Taxonomy, drafts, permissions, approvals, revisions | Rendering, scanner data, verdicts |
| Next.js (`web/`) | Page rendering, visual design, interactions | Content storage, editorial state |
| Vite scanner (`frontend/`) | Scan, report and history screens (until ported) | Editorial pages after their cutover |
| FastAPI + Supabase | Scans, verdicts, accounts, report reviews | Editorial content |

### Published-content contract

`src/content/contract.ts` is the only shape the app reads. Any source (the
fixture today, Drupal later, or a replacement CMS) supplies it, so Drupal can be
swapped without changing public URLs or templates.

- **Text only, no HTML.** Bodies are typed blocks (`p`, `h3`, `list`, `table`,
  `code`, `callout`, `stat`, `steps`) rendered as React text nodes. No
  `dangerouslySetInnerHTML` is used for content, so a compromised editor
  account cannot inject markup or script. The only raw output is JSON-LD,
  which goes through `serializeJsonLd` (escapes `<`, `>`, `&`, U+2028/9).
- **Published only.** `status` must be `published`. Drafts and previews are
  never part of this contract.
- **Validated at load.** Unknown block types, a `path` that does not match the
  slug, non-http(s) source URLs, protocol-relative internal links and duplicate
  anchors are rejected, which fails the build.
- **Portable.** Content, taxonomy terms (`topics`), approved media and URL
  mappings must be exportable in this format. Each integration documents what
  it can read or write and how to remove it.

`src/content/source.ts` defines `ContentSource`. Only the fixture source exists
in this pilot.

### Drupal trust boundary (required before staging)

- Next.js reads **server-side only**, through a read-only Drupal account scoped
  to published content. The Drupal origin sits behind origin access controls
  (for example a Cloudflare Access service token). JSON:API is in read-only
  mode, and the user and file resources are disabled.
- Draft preview is a separate, authenticated path on the editor hostname, and
  it is never cached.
- Publish events are authenticated (HMAC over body and timestamp, replay window,
  constant-time compare) and only identify what to refresh. Next.js then
  fetches the approved revision from its configured Drupal origin. It never
  uses content or URLs from the event payload.
- Drupal holds no scanner credentials and has no access to private reports. It
  receives only an approved evidence snapshot when an editor writes a case
  study. Contributor reviews stay in the scanner, shown beside the automated
  verdict, which remains authoritative.
- A named patch owner for Next.js and Drupal is assigned before staging.
  Dependencies are pinned exactly. No auth in Next.js middleware, and no Server
  Actions on the public site.

### Routing and assets at cutover

Next.js must not collide with paths the Vite site serves. Its own static files
live under `/_web/` (`public/_web/`) and its build assets under `/_next/`, and
neither path is used by the Vite site (which uses `/assets/`). For the first
cutover the edge sends only these paths to Next.js:

- `/guides` and `/guides/*` (only after the guide index is also built here)
- `/_next/*` and `/_web/*`

Links to pages this app does not serve are plain `<a>` elements (lint rule
`no-html-link-for-pages` is off on purpose), so navigation always does a full
request that the edge routes to the right origin.

Redirects (the 41 entries in `frontend/src/routes/redirects.js` at `62283b4`)
stay outside Next.js and Drupal, on the current site and later the edge, so a
CMS or frontend rollback cannot drop them.

### Deploy isolation (required before merge)

`web/` has its own CI workflow (`.github/workflows/web.yml`), triggered only by
`web/**`, the published article data it is exported from, and the sitemap.
It is deployed as its own service. The scanner service's Railway watch paths
must cover everything its Dockerfile copies at `62283b4`: `frontend/**`,
`src/**`, `scripts/**`, `Dockerfile`, `pyproject.toml`, `uv.lock`, `README.md`,
and `.dockerignore`. Prove on a nonproduction service that a `web/`-only commit
skips the scanner and that each build input still triggers it. These settings
live in the Railway dashboard, so record them here once set.

### Caching

The guide is prerendered (SSG). `next start` serves it with
`Cache-Control: s-maxage=31536000`, so a CDN in front must be purged by the
publish webhook (target: an ordinary publish is live within 5 minutes).
Withdrawal is tested separately, and withdrawn paths are enforced at the edge
before routing to either origin.

## Results (local, 2026-12-11)

Environment: Node 22.23, Next.js 16.5.1, React 19.3.1, from a clean checkout of
`origin/master` at `62283b4`.

- `npm audit`: 0 vulnerabilities
- `npm run lint`: pass
- `npm run typecheck`: pass
- `npm test`: 13/13 (contract rejects drafts, wrong paths, unknown blocks,
  `javascript:` URLs, protocol-relative links, duplicate anchors and unknown
  versions; JSON-LD cannot close its script tag; the fixture matches the
  published source; unpublished slugs cannot be exported)
- `npm run build`: pass; `/guides/audit-crx-zip-before-release` prerendered as
  static HTML, `/` static
- `next start` + `npm run check:html`: 27/27, including:
  - 200 for the guide, true 404 for an unknown guide and for a guide not yet migrated
  - one `<h1>` matching the title; page-specific `<title>` using the current
    `Title | ExtensionShield` rule; matching meta description
  - one canonical, equal to `https://extensionshield.com/guides/audit-crx-zip-before-release`
  - `og:url`, `og:type=article`; JSON-LD `TechArticle` and `FAQPage`
  - every section heading, every section anchor and the body text present in
    the initial HTML (no JavaScript needed)
  - security headers present, no `x-powered-by`, no localhost or staging URLs
  - homepage preview is `noindex` and ships a `prefers-reduced-motion` rule

## Known differences from the current guide page

- No "Read next" block: only one guide exists in this app.
- The guide copy is exactly what is published at `62283b4`. Any wording update
  is a content change, made later in Drupal, not in this PR.
- The homepage preview reuses the live homepage's published headline and copy.
  The evidence-to-verdict visual is an illustrative, simplified example, not a
  real scan and not the production decision table's rules. The design takes
  typography and motion direction from an external reference; the layout and
  animation are original.

## Still to do before any cutover

1. Drupal staging environment and the editorial workflow proof (separate approval).
2. Drupal adapter implementing `ContentSource` behind the trust boundary above.
3. Signed publish webhook, revalidation and CDN purge.
4. Guide index (`/guides`) and the remaining four guides.
5. Railway watch paths proven on a nonproduction service; hosting approved.
6. Cutover gate: raw HTML, canonicals, one sitemap entry point (migrated URLs
   removed from the legacy sitemap feed), all 41 redirects diffed on source,
   target and status, assets, and real 404s.
7. Rollback rehearsal covering the old guide index, legacy sitemap and old
   bundle, so a fallback cannot restore withdrawn material.
