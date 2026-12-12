# ExtensionShield public frontend

A local Next.js App Router pilot for one published guide and the `noindex`
homepage preview. Drupal 11 manages editorial revisions, approvals, and
taxonomy. Next.js renders the same `PublishedContent` contract from Drupal or
from the approved fixture.

## Fixture setup

Use Node 22 from `.nvmrc`. The fixture is the default content source.

```bash
cd web
npm ci
CONTENT_SOURCE=fixture NEXT_TELEMETRY_DISABLED=1 npm run build
CONTENT_SOURCE=fixture npm run start -- --hostname 127.0.0.1 --port 3100
# In a second terminal in web/
BASE=http://127.0.0.1:3100 npm run check:html
```

`npm run dev` starts the development server. `node scripts/export-fixture.mjs --check`
compares the fixture with the approved source in `frontend/src/data/articles`.
The exporter also requires that the slug appear in the existing sitemap.

## Drupal setup

Use Docker and DDEV. Run the install commands in a fresh, separate directory
from a shell currently in this worktree's `web/` directory.

```bash
pilot_web_dir="$PWD"
mkdir -p ~/Developer/ExtensionShield-drupal-local
cd ~/Developer/ExtensionShield-drupal-local
ddev config --project-name=extensionshield-drupal-local --project-type=drupal11 \
  --docroot=web --php-version=8.4 --host-webserver-port=18445 --performance-mode=none
ddev start
ddev composer create-project 'drupal/recommended-project:^11' --no-interaction
ddev composer require 'drush/drush:^13' --no-interaction
ddev drush site:install minimal --site-name='ExtensionShield Local Editorial' \
  --account-name=pilot_admin --account-pass="$(openssl rand -hex 24)" -y

mkdir -p web/modules/custom pilot
cp -R "$pilot_web_dir/drupal/extension_shield_pilot" web/modules/custom/
cp "$pilot_web_dir/drupal/seed.php" pilot/
cp "$pilot_web_dir/src/content/fixtures/guides/audit-crx-zip-before-release.json" pilot/guide.json
ddev drush en extension_shield_pilot -y
```

Create these two local configuration files once, using the same generated
secret on each side. The example assumes port 3100 for Next.js. DDEV reaches
that port through `host.docker.internal`.

```bash
umask 077
pilot_reader_password="$(openssl rand -hex 24)"
pilot_publish_secret="$(openssl rand -hex 32)"
cat > "$pilot_web_dir/.env.local" <<ENV
CONTENT_SOURCE=drupal
DRUPAL_ORIGIN=http://127.0.0.1:18445
DRUPAL_READER_USER=pilot_reader
DRUPAL_READER_PASSWORD=$pilot_reader_password
DRUPAL_PUBLISH_SECRET=$pilot_publish_secret
NEXT_TELEMETRY_DISABLED=1
ENV
cat > .ddev/settings.pilot.php <<PHP
<?php
\$settings['extension_shield_pilot_reader_password'] = '$pilot_reader_password';
\$settings['extension_shield_pilot_publish_secret'] = '$pilot_publish_secret';
\$settings['extension_shield_pilot_publish_url'] = 'http://host.docker.internal:3100/api/drupal/publish';
PHP
chmod u+w web/sites/default/settings.php
cat >> web/sites/default/settings.php <<'PHP'

require dirname(__DIR__, 3) . '/.ddev/settings.pilot.php';
PHP
ddev drush php:script pilot/seed.php
unset pilot_reader_password pilot_publish_secret
```

Run Next.js from `web/`. Use the Drupal configuration at both build and start.

```bash
cd "$pilot_web_dir"
npm run lint && npm run typecheck && npm test
npm run build
npm run start -- --hostname 127.0.0.1 --port 3100
```

In a second terminal, run `BASE=http://127.0.0.1:3100 npm run check:html` before
changing the imported guide. In the Drupal directory, run
`ddev drush queue:run extension_shield_pilot_publish` once Next.js is ready to
deliver the seed event. Re-run the worker after each publish or withdrawal
during local testing. The queue worker signs the event at delivery time.
Deliveries that fail stay queued for retry.

## Editorial workflow

Use a one-time Drupal login for each role. Run the command in the Drupal
project and substitute `pilot_reviewer` or `pilot_publisher` as needed.

```bash
ddev drush --uri=http://127.0.0.1:18445 uli --name=pilot_writer
```

Open `/admin/content` or `/node/add/guide` in Drupal. The Guide form has a
title, a summary, a public slug, a topic selection, and a plain-text JSON
field for the dates and typed article blocks. The first topic supplies the
category label. Copy the seed guide's structured JSON for an example, and set
`dateModified` when editing a guide. Drupal's **Preview** button renders the
draft body inside the CMS.

| Role | Actions |
| --- | --- |
| Writer | Save a draft, edit their own Guide, submit it for review |
| Reviewer | Open the latest revision, return it to draft, or approve it |
| Publisher | Publish an approved revision or withdraw a Guide |

A Guide's slug is fixed on first save. Draft, review, and approved revisions
of a published Guide leave the published default revision visible.
Only the Writer edits article fields during the workflow. Withdrawal makes
an unpublished revision the default, including when an edit is in progress.
To republish, send a new draft through review and approval.

To repeat the live test, edit the imported Guide as Writer and verify the
original public HTML. Submit, approve, then publish the revision. Run the
queue worker and confirm the edit is in the HTML. Repeat with a new slug,
fetching it while it is still a draft to verify the 404. After it publishes,
verify the body, H1, title, and canonical. Finally withdraw it, run the
queue worker, and verify the 404. Keep the same `next start` process running
through all of these steps.

## Publishing boundary

- A dedicated Drupal Basic Auth account can GET the pilot Guide endpoints.
  Those endpoints read published default revisions from the Guide bundle.
  Next.js validates each payload before passing it to the existing typed React
  blocks. The Drupal reader credentials stay in server configuration.
- Drupal queues a signed event on publish or withdrawal. The event contains
  the action and slug. Next.js checks the HMAC-SHA256 of the Unix timestamp,
  a period, and the raw body. It uses a five-minute window and a constant-time
  comparison, refetches from the configured Drupal origin, and invalidates
  the affected path. Duplicate and out-of-order deliveries read current
  Drupal state and can invalidate that path again safely.
- Fixture guides are prerendered. Drupal-backed guides render on demand
  without persistent response caching, including slugs created after build.
  Unknown slugs and guides without a published revision return HTTP 404.
  Canonicals continue to use `https://extensionshield.com`.
- Content uses the types in `src/content/contract.ts`. React renders block text
  as text nodes. The existing JSON-LD serializer escapes content for its
  script element. Drupal owns draft preview and approval.

## Local results (2026-12-11)

Tested with Node 22.22.1, Next.js 16.5.1, Drupal 11.5.0, Drush 13.8.1, and
DDEV 1.24.2.

- Lint, TypeScript, PHP syntax checks, and all 23 unit tests passed.
- Both content sources passed `next build` and all 27 raw-HTML checks under
  `next start`, including the imported guide's body, H1, title, and canonical.
- On one running Drupal-backed server, the authenticated Drupal preview
  showed the edit while draft, review, and approval left the public revision
  unchanged. Publishing exposed the edited body.
- A new slug returned 404 through approval, rendered complete HTML after
  publish, and returned 404 after withdrawal. Signed events delivered
  successfully, an unsigned event returned 401, and repeating the earlier
  publish event left the slug withdrawn. The Next.js process stayed the same
  throughout.

## Pending before staging or cutover

- Approve a staging host, protect the Drupal origin and webhook, assign Drupal
  and Next.js patch ownership, and verify queued delivery and retry monitoring.
- Build the guide index and migrate the remaining guides. Keep the scanner
  and homepage on their existing routes until each handoff is approved.
- Verify Railway watch paths on a nonproduction service. The scanner's
  build inputs include `frontend/**`, `src/**`, `scripts/**`, `Dockerfile`,
  `pyproject.toml`, `uv.lock`, `README.md`, and `.dockerignore`.
  Keep the `/_next/` and `/_web/` asset prefixes separate from `/assets/`.
- Validate the cutover sitemap, all 41 existing redirects, raw HTML, and
  true 404s. Rehearse rollback and confirm that edge routing and any CDN
  caching respect withdrawal throughout rollout and rollback.
