# How the frontend works

The details behind the [frontend README](../README.md).

## Where the text comes from

`CONTENT_SOURCE` picks one of two sources:

- `fixture` (the default): the text saved in `src/content/fixtures/`.
- `drupal`: the text published in Drupal.

Both go through the same check, `src/content/contract.ts`, so a page that fails it is never shown. Every address has its own route in `app/`. Drupal fills pages but can't create new addresses.

These stay in code on purpose:

- `/research/methodology` (`src/content/methodology.ts`), because it describes the decision code. A test fails if the two stop matching.
- Buttons, form labels, report wording and the words inside pictures. They belong to the design.
- For now, the short openings of the three list pages: Guides, Research and Case studies.

The homepage's pictures are in `src/components/home/`. Its example extensions are made up and labelled as examples, unless the page says "Real result" and links to the report.

If Drupal doesn't have a homepage text yet, the website shows the saved one, so the page keeps working between two deploys.

## Scans and reports

- `/scan` takes a store link, an ID or a name. A link or an ID starts a scan. A name looks through extensions that already have a report.
- `/scan/results/<id>` shows the report: the verdict, the reasons, then the evidence. The website never works out a verdict and never shows a score. Reports aren't listed in search engines.
- `/scan/upload` opens a CRX or ZIP file so you can look inside. It doesn't scan it.
- The daily limit comes from the scan API, and its message is shown as it is.

To run scans on your computer, start the scan API ([Get Started](../../docs/GET_STARTED.md)), copy `.env.example` to `.env.local`, and restart `npm run dev`. With `LOCAL_API_PROXY=1`, the website passes `/api` calls on to it. Never set that in production, where the router does this.

## Sign-in

Sign-in uses Supabase, with Google, an emailed link or a password. It's off until `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY` are set. Both are public values and are built into the site.

- `/auth/sign-in?next=<path>` is the sign-in page. Every provider returns to `/auth/callback`, which must be on Supabase's redirect list.
- The page to return to is kept in a ten-minute cookie.
- A sign-in started in one browser can't be finished in another.
- `proxy.ts` renews a session that is about to end, and marks those pages as private so they aren't cached.
- `/scan/history` and `/settings` need sign-in. A private report is shown only to its owner.

## Routing

Edit redirects, removed pages and pages hidden from search engines in one file, `content/routing/redirects.js`. Then run:

```bash
node scripts/sync-routing-manifest.mjs
```

It writes `edge/routing-manifest.json`, which both the router and the website read. GitHub's checks fail if it's out of date.

The router (`edge/worker.ts`) answers redirects and removed pages itself. It sends `/api` and `/health` to the scan API, except `/api/preview` and `/api/drupal`, and everything else to the website. An address nobody knows gets the website's 404 page.

It also keeps the icons of store extensions for a week, so most visitors get them without waiting for the scan API. Placeholders and the icons of uploaded files are never kept.

## Search engines

`/sitemap.xml` lists only published pages. Drafts, withdrawn pages and pages marked "noindex" are left out.

## Checks

| Command | What it checks |
| --- | --- |
| `npm run lint` | Code style |
| `npm run typecheck` | Types |
| `npm test` | Unit tests |
| `npm run build` | The site builds |
| `npm run check:html` | The finished pages. Start the site first with `npm run start`, or set `BASE` to its address |
| `node scripts/export-fixture.mjs --check` | The saved articles match `content/articles` |
| `node scripts/sync-routing-manifest.mjs --check` | The routing file is up to date |

GitHub runs all of them on every pull request that changes `web/`.
