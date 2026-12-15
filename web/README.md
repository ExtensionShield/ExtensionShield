# ExtensionShield public site (web/)

Next.js 16 (App Router, React 19, TypeScript strict, CSS Modules) renders the
public pages. Drupal 11 is the editorial back office: writers, reviewers and
publishers edit and approve content there, and Next.js reads only published
revisions through a small JSON API. The scanner pages (`/scan` and the
extension reports) read the FastAPI scan API; upload, history, settings and
sign-in stay on the current Vite app.

## Layout

| Path | What it is |
| --- | --- |
| `app/` | Routes. Each public path has its own route, so Drupal fills pages but cannot create URLs. |
| `src/content/contract.ts` | The content contract: types and validators for every payload. Fixtures and Drupal both pass through it. |
| `src/content/source.ts`, `drupal.ts` | The two content sources (`CONTENT_SOURCE=fixture` or `drupal`). |
| `src/content/methodology.ts` | `/research/methodology`, kept in git because it describes the decision code. |
| `src/content/fixtures/` | Approved copy exported from the current site. The default source. |
| `src/components/` | Shared layout and block renderers. `ArticleBlocks` renders every block type. |
| `src/scan/` | The scan API: `report.ts` reads a report (verdict, decision table, evidence; never a score), `server.ts` fetches it, `client.ts` makes the browser's search, start and status calls. |
| `proxy.ts`, `edge/` | 301 / 410 / noindex rules from one manifest, and the not-deployed Cloudflare Worker. |
| `scripts/` | Fixture export and drift checks, and the raw-HTML check. |
| `drupal/extension_shield_pilot` | The Drupal module: content model, workflow, read API, publish events, preview links. |
| `drupal/extensionshield_studio` | The Drupal theme for the sign-in screens only. Editors otherwise use Claro. |

## Run it

Node 22 (`.nvmrc`). Without `.env.local` the site reads the fixtures.

```bash
npm ci
npm run lint && npm run typecheck && npm test
npm run build
npm run start -- --hostname 127.0.0.1 --port 3100
BASE=http://127.0.0.1:3100 npm run check:html   # second terminal
```

`.env.example` lists every setting. For Drupal mode copy it to `.env.local`
and fill in the reader password and the two shared secrets. A hosted Drupal
sits behind Cloudflare Access: set `DRUPAL_ACCESS_CLIENT_ID` and
`DRUPAL_ACCESS_CLIENT_SECRET` (a service token), which every read sends. The
reader refuses a non-local `DRUPAL_ORIGIN` without them.

Drift checks, all safe to repeat:

```bash
node scripts/export-fixture.mjs --check       # article fixtures vs content/articles
node scripts/sync-routing-manifest.mjs --check
```

They read the content checkout from `scripts/content-repo.mjs`: `CONTENT_REPO`,
else this repository. `npm test` includes `tests/methodology.test.ts`,
which fails when `DECISION_VERSION` or the decision-table rows in the engine
(`src/extension_shield/governance/decision_refresh.py`,
`src/extension_shield/scoring/decision.py`) no longer match the methodology page.

Dev dependencies are build and test tools only.

## Content model (Drupal)

| Drupal type | Public paths | Fields |
| --- | --- | --- |
| Article (`guide`) | `/guides/<slug>`, `/research/<slug>`, `/research/case-studies/<slug>` | Collection and slug (fixed after first save), category, summary, dates, author, key findings, sections, citations, FAQ, related links |
| Basic page (`pilot_page`) | `/open-source`, `/open-source/programs`, `/contribute`, `/gsoc/ideas`, `/community`, `/about`, `/privacy-policy` | Path (fixed), description, intro, sections, related links |
| Homepage | `/` | Hero copy, "What we check" items, sections, featured links, FAQ |

Sections hold typed blocks (text, formatted text, subheading, list, table,
code, callout, statistics, steps, cards), stored as Paragraphs. Formatted text
is the one place editors use CKEditor: links, bold, italic, code and lists in
the "Formatted text" format. Drupal stores restricted HTML and publishes typed
nodes (`RichText.php`, `src/content/rich-text.ts`); anything else, including
`javascript:` and `data:` links, is refused on save and again by the contract.
A Basic page may have a header image with required alternative text. Images
are private Drupal files: the website serves them at `/_web/media/<id>/<name>`
through the read API, only while a published page (or an editor's preview)
uses them. Visitors never reach Drupal. The model is defined once in
`EditorialModel.php` and created by `EditorialSchema::install()`, which only
adds what is missing. Every Drupal-side check runs before a revision can enter
review; Next.js validates the payload again before rendering.

Workflow: Writer drafts and submits, Reviewer approves or returns, Publisher
publishes or withdraws. A published revision stays live until the next one is
published. On publish or withdrawal Drupal queues a signed event
(HMAC-SHA256 over timestamp and body, five-minute window); Next.js expires the
cached reads of what changed, reads the new revision and revalidates the
affected paths. Published reads are cached for up to an hour under those tags,
so pages keep working while Drupal is slow, restarting or down.

Delivery (`PublishGuide` queue worker, run by cron): Next.js answers 204 when
the page is refreshed. No answer, 408, 429 or 5xx is retried with a growing
delay (1, 2, 4 … minutes, at most an hour between tries, 10 attempts) and
logged as a warning. Any other status is a refusal: logged as an error and
dropped, so it never holds up later events. If events were lost (Next.js down
longer than the retries, a wrong secret), re-send every page:
`drush extension-shield:revalidate-all && drush queue:run extension_shield_pilot_publish`.
Log messages are under the `extension_shield_pilot` channel.

## Drupal setup (DDEV)

```bash
mkdir -p ~/Developer/ExtensionShield-drupal-local && cd ~/Developer/ExtensionShield-drupal-local
ddev config --project-name=extensionshield-drupal-local --project-type=drupal11 \
  --docroot=web --php-version=8.4 --host-webserver-port=18445 --performance-mode=none
ddev start
ddev composer create-project 'drupal/recommended-project:^11' --no-interaction
ddev composer require 'drush/drush:^13' 'drupal/paragraphs:1.23.0' --no-interaction
ddev drush site:install minimal --site-name='ExtensionShield Editorial' \
  --account-name=pilot_admin --account-pass="$(openssl rand -hex 24)" -y
```

Copy the module and theme, then enable the module:

```bash
web_dir=<path to this web/ directory>
rsync -a --delete "$web_dir/drupal/extension_shield_pilot/" web/modules/custom/extension_shield_pilot/
rsync -a --delete "$web_dir/drupal/extensionshield_studio/" web/themes/custom/extensionshield_studio/
mkdir -p pilot && cp "$web_dir"/drupal/{seed,import,check-editorial,check-publish-queue,check-public-withdrawal}.php pilot/
cp "$web_dir/src/content/fixtures/homepage.json" pilot/
ddev drush en extension_shield_pilot -y
```

Settings go in `.ddev/settings.pilot.php`, required from
`web/sites/default/settings.php`. Use new random values; the same secrets go
into `.env.local` (`DRUPAL_READER_PASSWORD`, `DRUPAL_PUBLISH_SECRET`,
`DRUPAL_PREVIEW_SECRET`):

| Setting | Purpose |
| --- | --- |
| `extension_shield_pilot_reader_password` | Password of `pilot_reader`, the read-only API account |
| `extension_shield_pilot_publish_secret` | Signs publish events |
| `extension_shield_pilot_publish_url` | `http://host.docker.internal:3100/api/drupal/publish` |
| `extension_shield_pilot_site_url` | `http://127.0.0.1:3100`, for View and Preview links |
| `extension_shield_pilot_preview_url` | Access-protected preview origin in hosted deployments. Local HTTP previews use the loopback site URL. |
| `extension_shield_pilot_preview_secret` | Signs preview links |
| `file_private_path` | Private files (header images), outside the web root, e.g. `/var/www/html/private` |

Then create the users and the Homepage, and import the published copy:

```bash
ddev drush php:script pilot/seed.php
node "$web_dir/scripts/export-fixture.mjs" --bundle pilot/articles.json
node "$web_dir/scripts/bundle-pages.mjs" --bundle pilot/pages.json
ddev drush php:script pilot/import.php
ddev drush queue:run extension_shield_pilot_publish   # once Next.js is running
```

`ddev drush php:script pilot/check-editorial.php` checks the formatted-text
rules (including script-injection attempts) and who can reach header images.
`ddev drush php:script pilot/check-publish-queue.php` checks publish delivery
(signature, retries, refusals, giving up, revalidate-all) against a mock
Next.js, with an empty queue.

`ddev drush php:script pilot/check-public-withdrawal.php` checks a temporary
guide's removal from Next.js and checks image withdrawal at the origin. Run
it against the local Drupal-mode Next.js server with an empty publish queue.

For an existing site, copy the module again and run `ddev drush updb -y`,
`ddev drush cr`, and `pilot/seed.php` (it only fills empty Homepage fields,
as one new published revision).

The import matches entries by their source id, adds no revision when nothing
changed, and leaves entries edited in Drupal alone unless they are named in
`IMPORT_REPLACE_EDITED=<slug or path>,...`. Changed copy goes through the same
draft → review → approve → publish steps as an editor's change.
`bundle-pages.mjs` bundles the Basic pages and case studies from their
committed fixtures. They were extracted from the current site's prerendered
pages before those pages moved here (checked identical on 2026-12-15), so
the fixtures are now their source until Drupal takes over.

## Hosted Drupal (staging, then production)

The image is `drupal/image/Dockerfile`: Drupal 11.5 with Paragraphs and Drush
(locked in `drupal/image/composer.lock`), the module, the theme, and
`bootstrap.php` with today's published copy bundled beside it. Build it from
the repository root:

```bash
docker build -f web/drupal/image/Dockerfile -t extensionshield-drupal .
```

Settings come only from the environment (`drupal/image/settings.php`):

| Variable | Setting |
| --- | --- |
| `DRUPAL_DB_HOST`, `DRUPAL_DB_PORT`, `DRUPAL_DB_NAME`, `DRUPAL_DB_USER`, `DRUPAL_DB_PASSWORD` | MariaDB |
| `DRUPAL_HASH_SALT` | At least 32 random characters |
| `DRUPAL_TRUSTED_HOSTS` | Comma-separated host names, e.g. `editor.extensionshield.com` |
| `EXTENSION_SHIELD_READER_PASSWORD` | `extension_shield_pilot_reader_password` |
| `EXTENSION_SHIELD_PUBLISH_SECRET` | `extension_shield_pilot_publish_secret` |
| `EXTENSION_SHIELD_PUBLISH_URL` | `extension_shield_pilot_publish_url` |
| `EXTENSION_SHIELD_SITE_URL` | `extension_shield_pilot_site_url` |
| `EXTENSION_SHIELD_PREVIEW_URL` | `extension_shield_pilot_preview_url` |
| `EXTENSION_SHIELD_PREVIEW_SECRET` | `extension_shield_pilot_preview_secret` |
| `EXTENSION_SHIELD_ACCESS_TEAM` | Cloudflare Access team domain, e.g. `<team>.cloudflareaccess.com` |
| `EXTENSION_SHIELD_ACCESS_AUD` | The Access application's AUD tag |
| `PORT` | Port Apache listens on (default 80) |
| `PUBLISH_WORKER` | `0` turns off the built-in publish worker |

Mount one volume at `/data`; public files go to `/data/public` and private
files (header images) to `/data/private`. The container runs the publish
worker beside Apache (`drupal/image/worker.sh`): the queue every 20 seconds and
cron every five minutes. It never installs or updates the site on start,
and the web installer and update scripts are not served: both run only
through Drush. Code and settings belong to root; the web server writes only
`/data` and `config/sync`. On a
fresh site, as `www-data` in `/opt/drupal`:

```bash
drush site:install minimal --site-name='ExtensionShield Editorial' --account-name=<admin> --account-pass=<random> -y
drush en extension_shield_pilot -y
drush updatedb -y
drush php:script pilot/bootstrap.php
drush extension-shield:revalidate-all
```

After a new image: `drush updatedb -y && drush cr`. `drupal/image/check.sh`
builds the image, installs a throwaway site with MariaDB
(`drupal/image/compose.yml`), runs the bootstrap and checks the read API. CI
runs it when the image or the published copy changes.

- `drupal/bootstrap.php` prepares a hosted site instead of `seed.php`: the
  `pilot_reader` account (password from settings), one identified
  `content_import` account that imports run under, the Homepage if there is
  none, then the bundled Articles and Basic pages. It creates no shared test
  logins and refuses to run while they exist. Order: enable the module,
  `drush updatedb`, `drush php:script bootstrap.php`,
  `drush extension-shield:revalidate-all`.
- Publish delivery needs an always-on worker in the Drupal service. Every 15–30 seconds it runs
  `drush queue:run extension_shield_pilot_publish`, and `drush cron` every five minutes as the backup.
- Drupal sits behind Cloudflare Access. Next.js reads it with an Access service
  token (`DRUPAL_ACCESS_CLIENT_ID`, `DRUPAL_ACCESS_CLIENT_SECRET`) as well as
  Basic auth as `pilot_reader`.
- Drupal checks the Access token on every request (`AccessGate`, before the
  page cache), so a request that reaches the host directly is refused with
  403. The container will not start on a host other than `localhost` without
  `EXTENSION_SHIELD_ACCESS_TEAM` and `EXTENSION_SHIELD_ACCESS_AUD`. Give the
  service no host-generated public address; only the Access hostname.
- The edge Worker's `STAGING_HOST` marks every response on the staging
  hostname `noindex` and `no-store`. Before the Worker is attached to the live
  zone, `npm run check:routes -- <origin>` must pass on the current site and,
  with `--staging`, through the staging edge.

## Editors

- Sign in at `/user/login` on Drupal (locally
  `http://extensionshield-drupal-local.ddev.site/user/login`) with a username
  or email address. Only an administrator creates accounts.
  `ddev drush uli --name=pilot_writer` prints a one-time link.
- "View" on an entry opens the live page on the website, or the preview when
  it is unpublished. "Preview on website" and "Latest version" open the last
  saved revision in the site's design: Drupal signs a ten-minute token,
  `/api/preview` checks it and turns on draft mode for that browser. Preview
  responses are `noindex` and `no-store`. Drupal renders no pages of its own
  for this content.

## Sign-in

Supabase sign-in with Google, GitHub, an emailed link or a password, with the
session in cookies (`@supabase/ssr`), so server-rendered pages know who is
signed in. `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY` turn
it on; they are built into the client bundle.

- `/auth/sign-in?next=<path>` is the sign-in page. Every provider returns to
  `/auth/callback`, the address already on Supabase's redirect list; the page to
  return to rides in a ten-minute `es_auth_next` cookie, not in that URL.
- Only PKCE codes are accepted at the callback (no `token_hash` links), so a
  sign-in started in one browser cannot complete in another.
- `/auth/sign-out` (POST, same-origin only) signs this browser out. `/auth/diagnostics` is 410.
- `proxy.ts` refreshes an expiring session before a page renders, only for
  requests that carry a session cookie, and marks those responses
  `private, no-store`.
- The `auth` route group is `live: false`, so production still signs in on the
  current site, and the header links there. On the preview host every path
  reaches this app, so sign-in can be tested there first (the preview host's
  `/auth/callback` must be on Supabase's redirect list). When the group goes
  live, `SessionHandover` moves a session the current site kept in
  localStorage into cookies, once, so nobody is signed out by the switch.

### Signed-in pages

- `/scan/history` reads `GET /api/history` on the server with the user's access
  token (never cached). Rows whose report must be re-run are re-run from the
  browser, at most eight a visit, as on the current site. `?signin` opens the
  sign-in page.
- `/settings` shows the account and the community contributor switch
  (`is_contributor` in the user's Supabase metadata).
- A private report's owner sees it through the report 404 (`PrivateReport`),
  using the cookie session, or the current site's stored session until the
  cutover. Scans started while signed in here carry the user's token, so they
  appear in scan history.
- Old addresses answer from here once their group is live: `/history`,
  `/scan-history` and `/reports` with 307 to `/scan/history`, and
  `/reports/<id>`, `/extension/<id>` and `/scanner/{results,progress}/<id>` with
  301 to the report. They stay out of the public routing manifest.
- The `account` and `old-paths` groups go live together with `auth`.

## Routing

`content/routing/redirects.js` is the only place redirect, 410 and noindex
rules are edited. `scripts/sync-routing-manifest.mjs` writes them to
`edge/routing-manifest.json` (CI fails if it is out of date), and the current
Vite site imports the same file.

- `edge/worker.ts` (`wrangler.toml` has no routes; see "Going live") answers 301s
  and 410s itself and forwards everything else to `NEXT_ORIGIN` or
  `LEGACY_ORIGIN`.
- `edge/routes.config.ts` has one switch per route group. Since 2026-12-15
  every group is live except `community`, `careers-apply` and `challenge`. The most
  specific group wins, so `/research/methodology` keeps its own switch inside
  `/research`. A group's `except` paths are never sent to Next.js. Cut over by setting `live: true`; roll back by setting `false`.
- Groups: articles, methodology, open-source, company (with `/careers`, not
  its apply form), careers-apply (the form, which posts to
  `/api/careers/apply`), landing (five landing pages and `/glossary`), one
  challenge edition, the `/challenge` hub, homepage, scan, sitemap.
- The header and footer carry the current site's destinations. The GitHub
  star count is fetched on the server and cached for an hour
  (`src/lib/github.ts`). Sign in links to `/scan/history` on the current
  site, which offers sign-in to signed-out visitors.
- `proxy.ts` applies the same 301s and 410s inside Next.js for direct and
  staging access.
- Unknown paths get the 404 page in the site shell. Removed paths get the
  self-contained 410 page from `edge/router.ts`, the same from the Worker and
  from Next.js.

## Going live

- Next.js runs on Railway as the `web` service of the ExtensionShield
  project (production environment), built from this folder with
  `railway.json` (Railpack, Node from `.nvmrc`). Its settings are
  `CONTENT_SOURCE=fixture`, `SCAN_API_ORIGIN` (the scanner's Railway
  address), `NEXT_TELEMETRY_DISABLED=1` and `PORT=3000`. Its own address,
  `web-production-d762b842.up.railway.app`, is the Worker's `NEXT_ORIGIN`;
  every page there carries its extensionshield.com canonical.
- Deploy the Worker with `npx wrangler deploy --env production` from `edge/`.
  `[env.production]` in `wrangler.toml` carries the route
  `extensionshield.com/*`, so every production deploy keeps the Worker
  attached. After a deploy, `npm run check:routes -- https://extensionshield.com`
  must pass every rule. The account is on the Workers free plan (100,000
  requests a day).
- The Worker tells the scan API which visitor a request came from: on every
  request it forwards to the current site it sends the address Cloudflare
  reports, together with a secret the two share, `ES_EDGE_SECRET` (32
  characters or more). Set the same value on the Worker, with
  `npx wrangler secret put ES_EDGE_SECRET --env production` from `edge/`,
  and on the API service, then deploy the Worker. It is a secret, never a
  var in `wrangler.toml`. The API counts its per-address limits by that
  address only when the secret matches and the connection comes from
  Cloudflare; with either side unset it counts by the connecting address.
- Since 2026-12-15 every group in `edge/routes.config.ts` is live. Roll a group back by setting it to `false` and deploying
  (it takes effect within seconds), or delete the route in the Cloudflare
  dashboard (Workers Routes) to take the Worker out entirely.
- Only `/api` stays on the current site (FastAPI).
- Analytics: `src/components/Analytics.tsx` loads the current site's Google
  Tag Manager container and Google Ads tag and counts page views at
  `/api/telemetry/pageview`, only on extensionshield.com (`src/lib/analytics.ts`).
  The IDs are public by design; nothing else is sent from Railway's address,
  previews or local copies.

## Scanner and reports

- `/scan` is the scan field (`ScanBox` with `search`: a store
  link or ID starts a scan, a name lists extensions that already have a
  report). `/scan?url=…` starts the scan and follows it.
- `/scan/results/<extension id or slug>` is server-rendered from
  `GET /api/scan/results/…` on every request, noindex with a self canonical.
  It leads with the verdict, the deciding finding, its basis and decision
  row, then the three assessments and the evidence by layer. A report without
  a deciding decision table (older scanner versions) shows its verdict, the
  recorded reasons and "Rescan needed". A running scan shows progress and
  then the report; a report the API no longer serves offers a rescan; anything
  else is a 404. `/scan/progress/<id>` redirects to the report URL.
- The browser calls `/api/recent`, `/api/scan/trigger`, `/api/scan/status`,
  `/api/scan/icon` and `/api/scan/report` (PDF) on the same origin. In
  production the edge sends `/api` to FastAPI. Locally, `SCAN_API_ORIGIN` at
  build time makes Next.js forward those paths (`next.config.ts`); the server
  reads use it at runtime. Scans are anonymous, so the API's anonymous limits
  apply (1 deep scan a day, a 3-minute cooldown, 6 starts a minute); its 429
  messages are shown as they are.
- The `scan` route group is off. `/scan/upload` and `/scan/history` are
  excluded from it and stay on the current site.

Whole-site local review: set `LEGACY_ORIGIN=http://127.0.0.1:8007` (the local
FastAPI serving the current site) at build time. Any path this app has no page
or file for is then answered by the current site, so one port shows the site
as the edge router will with every group live: `/scan/upload`,
`/scan/history`, and the current site's scripts and API. `/api/careers/apply`
is forwarded to `SCAN_API_ORIGIN` like the scan calls. Unknown paths get
the current site's 404, as through the Worker. Never set it in production.

Local scanner: `make api` in the repository (or `uv run uvicorn
extension_shield.api.main:app --port 8007`) after `make install`, which also
installs the pinned Semgrep; without it every scan reports code coverage as
failed. `check:html` checks report pages when given IDs the API holds:
`SCAN_REPORTS=assessed:<id>,older:<id>`.

## Sitemap and indexing

`/sitemap.xml` indexes `/sitemaps/pages.xml` (published Basic pages and the
methodology), `/sitemaps/articles.xml` (published articles and their indexes)
and `/sitemaps/app.xml` (`/` and the scanner entry points). Together they
list exactly the current site's indexable pages, without the retired
`/extension-risk-score`. A Basic page under a noindex path in the routing
manifest, such as `/careers/apply`, is never listed. Drafts and withdrawn
entries are never listed. `robots.txt` closes only
`/api/drupal/` and `/api/preview`.

## Homepage

The homepage's illustrations (the hero, the access demo and the
pipeline) are components in `src/components/home/`. Every example is a
made-up extension, labelled as one, and its verdict follows the decision
table. Motion runs only when the illustration is on screen, has a pause
control, and does not start under `prefers-reduced-motion`. The headline and
illustrations are in code; Drupal supplies the hero note, the sections, the
FAQ and the featured links.
