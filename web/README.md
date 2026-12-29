<div align="center">

<img src="public/extension-shield-logo.svg" alt="" width="72" height="72" />

# The ExtensionShield website

The code behind [extensionshield.com](https://extensionshield.com): the pages, the scan page and the reports.

[Start here](#start-here) · [Set up Drupal](#set-up-drupal) · [Find your way](#find-your-way) · [Before a pull request](#before-you-open-a-pull-request)

</div>

## How it fits together

<p align="center"><img src="docs/assets/how-it-fits.svg" width="880" alt="Visitors reach a router, which sends page addresses to the website and scan calls to the scan API. The website shows the homepage and articles, the scan page and reports, and sign-in and history. Editors write, check and publish in Drupal, which is private. The website reads only published text from it." /></p>

- **Website:** the pages people see, built with Next.js.
- **Drupal:** where editors write the text. Visitors never reach it.
- **Scan API:** checks extensions and decides the verdict. It lives in [`../src`](../src).
- **Router:** a small Cloudflare Worker that sends each address to the right place.

## Why we built it this way

- **Words and code are separate.** Fixing a sentence shouldn't need a developer.
- **More than one step before anything goes live.** A page is written, reviewed, then published.
- **The site doesn't depend on Drupal every minute.** It keeps a copy of published pages for up to an hour.
- **The website never decides a verdict.** It shows what the scanner found, with the evidence.

## Start here

You need [Node.js 22](https://nodejs.org). You don't need Drupal or any passwords: the page text is saved in this repository.

```bash
git clone https://github.com/ExtensionShield/ExtensionShield.git
cd ExtensionShield/web
npm ci
npm run dev
```

Open **http://localhost:3000**. That's enough to work on the design and the pages.

To run scans too, start the [scan API](../docs/GET_STARTED.md) and copy `.env.example` to `.env.local`.

## Set up Drupal

You only need this to work on the editor or its content types. Install and start [Docker](https://docs.docker.com/get-started/get-docker/) first, then run these from `web/`:

```bash
npm run drupal        # installs Drupal, loads our pages, prints a sign-in link
npm run dev:drupal    # starts the website with text from Drupal
```

Open **http://127.0.0.1:3100** for the website, and the printed link for Drupal. If `npm run dev` is still running, stop it first.

**Try it:** in Drupal, open **Content**, pick a page and choose **Edit**. Save it as Draft, then Review, then Approved, then Published. The website shows your change within about a minute.

| I want to | Run |
| --- | --- |
| Get a new sign-in link | `npm run drupal -- login` |
| Stop it and keep my edits | `npm run drupal -- stop` |
| Delete it and start again | `npm run drupal -- reset` |

Everything stays on your computer. More in [Working with Drupal](docs/drupal.md).

## How a page gets published

<p align="center"><img src="docs/assets/publishing.svg" width="880" alt="Four steps. A writer saves a draft. A reviewer checks it, and sends it back if it needs a change. A publisher says yes. The live page then updates itself. Visitors keep seeing the old page until it is published." /></p>

## Find your way

| I want to change | Look in |
| --- | --- |
| Text on a live page or article | Drupal, not this repository |
| A page's address or layout | [`app/`](app) |
| How a part of a page looks | [`src/components/`](src/components) |
| The homepage's pictures and layout | [`src/components/home/`](src/components/home) |
| Colors, sizes and spacing | [`app/globals.css`](app/globals.css) |
| How a scan report is read and shown | [`src/report/`](src/report), [`src/components/report/`](src/components/report) |
| The text used without Drupal | [`src/content/fixtures/`](src/content/fixtures) |
| What editors can fill in | [`drupal/extension_shield_pilot/`](drupal/extension_shield_pilot) |
| Redirects | [`content/routing/redirects.js`](content/routing/redirects.js) |

## Before you open a pull request

```bash
npm run lint
npm run typecheck
npm test
npm run build
```

Then add a screenshot if something looks different. New here? Start with [Contributing](../docs/CONTRIBUTING.md) or pick an [issue](https://github.com/ExtensionShield/ExtensionShield/issues).

## Learn more

- [Working with Drupal](docs/drupal.md): content types, editing, updates and hosting
- [How the website works](docs/website.md): scans, sign-in, routing and search engines
- [Putting it live](docs/deploy.md): for maintainers
