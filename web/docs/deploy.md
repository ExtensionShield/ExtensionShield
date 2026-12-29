# Putting it live

For maintainers. A merge to `master` doesn't update the website by itself.

## The order

When a change needs all of them:

1. Drupal, if its module or content types changed ([steps](drupal.md#the-hosted-drupal)). Fill any new homepage fields.
2. New pages, published in Drupal. A link to a page that isn't published yet is a 404.
3. The website
4. Text in Drupal that describes the new website, such as an answer in the homepage questions
5. The router, if anything in `edge/` or the redirects changed

## Website

It runs on Railway as the `web` service, built from this folder with `railway.json`.

| Setting | What it is |
| --- | --- |
| `CONTENT_SOURCE` | `drupal` |
| `DRUPAL_ORIGIN`, `DRUPAL_READER_USER`, `DRUPAL_READER_PASSWORD` | Where Drupal is, and the read-only account |
| `DRUPAL_ACCESS_CLIENT_ID`, `DRUPAL_ACCESS_CLIENT_SECRET` | Gets the website through Cloudflare Access to Drupal |
| `DRUPAL_PUBLISH_SECRET`, `DRUPAL_PREVIEW_SECRET` | The same values as in Drupal |
| `SCAN_API_ORIGIN` | The scan API's address |
| `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY` | Sign-in. Set them before the build |

`.env.example` explains each one.

## Router

From `edge/`:

```bash
npx wrangler deploy --env production
```

Then, from `web/`, check the redirects and the removed pages:

```bash
npm run check:routes -- https://extensionshield.com
```

- To undo a router change, deploy the previous version.
- Keep the route `extensionshield.com/*` on the Worker. Without it, page requests reach the scan API, which has no pages.
- `ES_EDGE_SECRET` lets the scan API trust the visitor address the router passes on, for its daily limits. Set the same value (32 characters or more) on both with `npx wrangler secret put ES_EDGE_SECRET --env production`, and never write it in `wrangler.toml`.

## Analytics

Page views and the Google tags run only on extensionshield.com (`src/lib/analytics.ts`), never on previews or local copies.
