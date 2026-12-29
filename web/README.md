<div align="center">

<img src="public/extension-shield-logo.svg" alt="" width="72" height="72" />

# ExtensionShield Frontend

The Next.js site and headless Drupal CMS behind [extensionshield.com](https://extensionshield.com).

**Next.js 16** · **React 19** · **TypeScript** · **Drupal 11** · **Cloudflare Workers** · **Supabase**

[Architecture](#architecture) · [Project map](#project-map) · [Get started](#get-started) · [Design decisions](#design-decisions) · [Security](#security) · [Troubleshooting](#troubleshooting)

**Go to:** [Main README](../README.md) · [Backend guide](../src/extension_shield/README.md)

</div>

## Architecture

<p align="center"><img src="docs/assets/architecture.svg" width="880" alt="Three layers. At the top, Drupal, a private headless CMS: a writer saves a draft, a reviewer checks it or sends it back, and a publisher says yes. Only published words go down to the frontend. In the middle, a visitor reaches the router, a Cloudflare Worker, which sends pages to the frontend, built with Next.js and React in this folder. The frontend shows the pages, the scan page and the reports. At the bottom, the backend, built with Python and FastAPI in the src folder: the router passes it a new scan, it collects the extension, checks it without running it, and decides a verdict with evidence. The frontend reads the finished report from it." /></p>

- **A page** is written, reviewed and published in Drupal. Drupal then tells the frontend, which updates that page.
- **A scan** goes through the router to the [backend](../src/extension_shield), which decides the verdict. The frontend only shows the report.
- **Where they connect:** the browser [starts a scan](src/scan/client.ts) under `/api`, and the frontend [reads the report](src/scan/server.ts) from the address in `SCAN_API_ORIGIN`. [See inside a scan](../src/extension_shield/README.md#architecture).
- **Sign-in** uses Supabase. You only need an account for things like your scan history.

## Project map

Everything here is inside the `web` folder. Click a card to open it.

<p>
<a href="app"><img src="docs/assets/find/app.svg" width="280" alt="app/: Every page and its address, and the site's colors" /></a>
<a href="src"><img src="docs/assets/find/src.svg" width="280" alt="src/: The code behind the pages, opened up below" /></a>
<a href="public"><img src="docs/assets/find/public.svg" width="280" alt="public/: Logos, icons and page images" /></a>
<a href="drupal"><img src="docs/assets/find/drupal.svg" width="280" alt="drupal/: Content types, roles and the local Drupal setup" /></a>
<a href="content"><img src="docs/assets/find/content.svg" width="280" alt="content/: Saved articles and the list of redirects" /></a>
<a href="edge"><img src="docs/assets/find/edge.svg" width="280" alt="edge/: The router that runs on Cloudflare" /></a>
<a href="tests"><img src="docs/assets/find/tests.svg" width="280" alt="tests/: Unit tests for the site and the router" /></a>
<a href="scripts"><img src="docs/assets/find/scripts.svg" width="280" alt="scripts/: Checks for finished pages, redirects and saved text" /></a>
<a href="docs"><img src="docs/assets/find/docs.svg" width="280" alt="docs/: Guides to Drupal, the site and putting it live" /></a>
</p>

**Inside `src/`**

<p>
<a href="src/components"><img src="docs/assets/find/src-components.svg" width="280" alt="src/components/: The parts pages are built from" /></a>
<a href="src/content"><img src="docs/assets/find/src-content.svg" width="280" alt="src/content/: Reads the text from Drupal and checks it" /></a>
<a href="src/scan"><img src="docs/assets/find/src-scan.svg" width="280" alt="src/scan/: Starts scans and reads their results" /></a>
<a href="src/report"><img src="docs/assets/find/src-report.svg" width="280" alt="src/report/: Turns a scan's result into a readable report" /></a>
<a href="src/auth"><img src="docs/assets/find/src-auth.svg" width="280" alt="src/auth/: Sign-in, sessions and profiles" /></a>
<a href="src/upload"><img src="docs/assets/find/src-upload.svg" width="280" alt="src/upload/: Opens a CRX or ZIP in the browser" /></a>
</p>

Small shared helpers, such as the security policy and the sitemap, are in [`src/lib/`](src/lib). The backend is outside this folder, in [`../src/extension_shield/`](../src/extension_shield).

**Documents**

There are three: [How the frontend works](docs/website.md), [Working with Drupal](docs/drupal.md) and [Putting it live](docs/deploy.md). Each topic below opens the right part, next to the code it describes.

| Topic | Code |
| --- | --- |
| [Where the words come from](docs/website.md#where-the-text-comes-from) | [`src/content/`](src/content) |
| [Scans and reports](docs/website.md#scans-and-reports) | [`src/scan/`](src/scan), [`src/report/`](src/report) |
| [Sign-in](docs/website.md#sign-in) | [`src/auth/`](src/auth), [`proxy.ts`](proxy.ts) |
| [Router and redirects](docs/website.md#routing) | [`edge/`](edge), [`redirects.js`](content/routing/redirects.js) |
| [Search engines](docs/website.md#search-engines) | [`src/lib/sitemap.ts`](src/lib/sitemap.ts) |
| [The automatic checks](docs/website.md#checks) | [`tests/`](tests), [`web.yml`](../.github/workflows/web.yml) |
| [What editors can fill in](docs/drupal.md#what-editors-can-fill-in) | [`EditorialModel.php`](drupal/extension_shield_pilot/src/EditorialModel.php) |
| [Writers, reviewers and publishers](docs/drupal.md#who-does-what) | [`check-editorial.php`](drupal/check-editorial.php) |
| [What happens after Publish](docs/drupal.md#what-happens-after-publish) | [`PublishEvents.php`](drupal/extension_shield_pilot/src/PublishEvents.php) |
| [Drupal on your computer](docs/drupal.md#the-local-drupal) | [`local.sh`](drupal/local.sh) |
| [Hosting Drupal](docs/drupal.md#the-hosted-drupal) | [`drupal/image/`](drupal/image) |
| [Putting the site live](docs/deploy.md) | [`railway.json`](railway.json), [`wrangler.toml`](edge/wrangler.toml) |

<details>
<summary><b>I want to change something. Where do I look?</b></summary>

| To change | Look in |
| --- | --- |
| Text on a live page or article | Drupal, not this repository |
| Colors, sizes and spacing | [`app/globals.css`](app/globals.css) |
| The homepage's pictures and layout | [`src/components/home/`](src/components/home) |
| How a report looks | [`src/components/report/`](src/components/report) |
| What editors can fill in | [`drupal/extension_shield_pilot/`](drupal/extension_shield_pilot) |
| Text shown without Drupal | [`src/content/fixtures/`](src/content/fixtures) |
| Redirects | [`content/routing/redirects.js`](content/routing/redirects.js) |

</details>

## Get started

Three short chapters, written for macOS and Linux. The first is enough to change how things look.

<details>
<summary><b>Chapter 1: Run the frontend</b></summary>

You need [Git](https://git-scm.com/downloads) and [Node.js 22](https://nodejs.org). No passwords and no Drupal: the words are saved in this repository.

1. Get the code.

   ```bash
   git clone https://github.com/ExtensionShield/ExtensionShield.git
   ```

2. Go to the frontend folder.

   ```bash
   cd ExtensionShield/web
   ```

3. Install what it needs.

   ```bash
   npm ci
   ```

4. Start the site.

   ```bash
   npm run dev
   ```

**You should see** the homepage at **http://localhost:3000**.

**Now try it:** open [`app/globals.css`](app/globals.css), change `--brand-emerald` to `#7c3aed` and save. The buttons turn purple. Change it back, and you've made your first edit.

</details>

<br />

<details>
<summary><b>Chapter 2: Add Drupal and publish a page</b></summary>

Now get your own Drupal. Start [Docker](https://docs.docker.com/get-started/get-docker/), stop `npm run dev`, and stay in the `web` folder.

1. Install Drupal and load our pages. It ends with a sign-in link.

   ```bash
   npm run drupal
   ```

2. Start the site with the words from Drupal.

   ```bash
   npm run dev:drupal
   ```

**You should see** the same site at **http://127.0.0.1:3100**. This time, its words come from Drupal.

**Now try it:** publish a change to the page at **http://127.0.0.1:3100/open-source**.

1. Open the sign-in link and choose **Log in**. You can skip the password form that follows.
2. Go to **Content**, find "Built in the Open" and choose **Edit**.
3. Change the text in **Intro paragraphs**. At the bottom, set **Change to** to Draft, and save.
4. Edit it three more times, choosing In review, then Approved, then Published.

Your change is on the site within about a minute. You did every step because you signed in as the administrator. Writers, reviewers and publishers can each do only their own.

| I want to | Run |
| --- | --- |
| Get a new sign-in link | `npm run drupal -- login` |
| Stop it and keep my edits | `npm run drupal -- stop` |
| Delete it and start again | `npm run drupal -- reset` |

It all stays on your computer.

</details>

<br />

<details>
<summary><b>Chapter 3: Add the backend and run a scan</b></summary>

This is what makes the Scan button work. You also need [uv](https://docs.astral.sh/uv/getting-started/installation/), which installs Python for you. Stop the site if it's running, and go to the main `ExtensionShield` folder.

1. Install the scanner and its tools.

   ```bash
   make install
   ```

2. Tell the frontend where the backend is.

   ```bash
   cp web/.env.example web/.env.local
   ```

3. Start the backend, and leave it running.

   ```bash
   make api
   ```

4. Open a second terminal in the same folder, and start the site.

   ```bash
   make web
   ```

**You should see** the backend's own guide at **http://localhost:8007/docs**.

**Now try it:** open **http://localhost:3000/scan** and paste a Chrome Web Store link. The report you get was made on your computer.

Stuck? [Get Started](../docs/GET_STARTED.md) has the details.

</details>

## Design decisions

- **A CMS**, because writing, reviewing and publishing are different jobs. Each has its own role, and nothing jumps from draft to live.
- **Drupal**, because roles, review steps and page history come built in. I'm a Drupal engineer, and it's the best fit I know for this.
- **Headless, with Next.js**, so I can redesign the site without touching the content. Visitors never reach Drupal, and if it goes down, pages people have already opened stay up.

## Security

The main places where one part trusts another, and what guards each one. The links open the code behind it.

| Where | What protects it |
| --- | --- |
| Drupal | It sits behind Cloudflare Access. The site signs in with an account that can only read, and [a check](drupal/check-editorial.php) proves it |
| Drupal to the frontend | "This page changed" messages are [signed with HMAC-SHA256](src/content/publish-event.ts) and refused after five minutes |
| Content | Checked when an editor saves, and [again before it's shown](src/content/contract.ts) |
| The browser | Every page has a [Content Security Policy](src/lib/csp.ts). Sign-in, upload, history and settings have a stricter one |
| Extension code | The backend reads it and never runs it |
| Secrets | Kept out of the repository. A [secret scan](../.github/workflows/ci.yml) runs on every pull request |

Found a security problem? Please [report it privately](../docs/SECURITY.md).

## Troubleshooting

| What you see | What to do |
| --- | --- |
| Words are wrong | Fix them in Drupal, not in the code |
| I published, but the page looks old | Wait a minute, then [send it again](docs/drupal.md#what-happens-after-publish) |
| "Reports are unavailable right now" | The backend isn't answering. On your computer, run `make api` |
| "The scan could not be started" | The same. Also check that `.env.local` exists, then restart the frontend |
| Older pages work, but one shows an error | Drupal isn't answering. Start it again |
| Drupal won't start | See [Working with Drupal](docs/drupal.md#the-local-drupal) |

Still stuck? [Open an issue](https://github.com/ExtensionShield/ExtensionShield/issues) and say what you saw.

## Contributing

New here? Read [how to contribute](../docs/CONTRIBUTING.md), then pick an [issue](https://github.com/ExtensionShield/ExtensionShield/issues).

<details>
<summary><b>Before you open a pull request: four checks</b></summary>

Run these from the `web` folder.

1. Check the code style.

   ```bash
   npm run lint
   ```

2. Check the types.

   ```bash
   npm run typecheck
   ```

3. Run the tests.

   ```bash
   npm test
   ```

4. Make sure the site builds.

   ```bash
   npm run build
   ```

Add a screenshot if something looks different.

</details>
