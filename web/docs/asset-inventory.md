# Public asset and typography inventory

Source inspected: ExtensionShield commit `62283b45cbb21bb216cc2237d35a2a92b1cfd7bc`.
The tracked `frontend/` tree at pilot baseline `7a3a7f2` matches this commit.
The inventory covers `frontend/public/` and `frontend/src/assets/`, with
references traced through Vite's JSX, CSS, SCSS, HTML, and metadata helpers.
The pages in this milestone keep the pilot's structure.

## Asset decisions

| Tracked Vite asset | Where it is used | Decision |
| --- | --- | --- |
| `public/extension-shield-logo.svg` | `HomePage.jsx` uses the static file. The navbar and footer use the same shield paths and gradient in `ShieldLogo.jsx`. | Already present, identical blob. Keep `/_web/extension-shield-logo.svg` for the pilot header. |
| `public/favicon-32x32.png`, `favicon-48x48.png` | `index.html` first-party favicon and shortcut icon metadata, plus the scanner manifest. | Already present, identical 48×48 body for both names. Keep the existing Next.js URL and declare its actual 48×48 size. |
| `public/favicon-16x16.png` | Small favicon declared in `index.html` and the scanner manifest. | Needed for browser chrome. Copy the verified 16×16 PNG and declare it alongside the 48×48 PNG. |
| `public/apple-touch-icon.png`, `favicon-192x192.png`, `favicon-256x256.png` | iOS touch icon in `index.html` and icon variants in the scanner manifest. | Needed for shared touch metadata. Copy only `apple-touch-icon.png`. All three are byte-identical 256×256 PNGs. |
| `public/extension-shield-logo.png`, `extension-shield-logo-512.png`, `extension-shield-logo-1024.png` | First-party raster exports of the shield from `scripts/export-logo-png.mjs`. | Copy the 256×256 version for the organization logo in guide structured data. The 512×512 and 1024×1024 variants are distinct size exports with no separate use in this pilot. |
| `public/og.png` | Public SEO defaults in `seoUtils.js`, article images in `ArticlePage.jsx` and research metadata, and the organization logo in `index.html`. | Needed for public share previews. Copy the unchanged first-party 1200×630 graphic to `/_web/og.png` and use it for guide Open Graph, Twitter, and article metadata. |
| `public/favicon-64x64.png`, `favicon-128x128.png`, `favicon-512x512.png` | Vite icon metadata and scanner install manifest. | Additional sizes of the same favicon design. The 64×64 and 128×128 names contain byte-identical 128×128 PNGs. Leave these larger variants with Vite. |
| `public/logo.png` | Organization logo in the structured data of `HomePage.jsx` and `PrivacyPolicyPage.jsx`. | Unclear reuse need for this distinct 344×448 legacy raster. The Next.js guide uses the verified square shield export for the same metadata role. |
| `public/extensionshield_extension_unavailable_illustration.svg` | `ScanResultsPageV2.jsx` unavailable-extension state. | Scanner-only. Leave with Vite. |
| `public/hero-scans/*.png` | The public homepage scan carousel in `HomePage.jsx`. | Unclear redistribution rights. These are third-party extension marks tied to scanner examples, so they were left for later review. The files are `aapbdbdomjkkjkaonfhkkikfgjllcleb.png`, `aeblfdkhhhdcdjpifhhbdiojplfjncoa.png`, `ddkjiahejlhfcafbddmgiahcphecmpfh.png`, `kdpelmjpfafjppnhbloffcjpeomlnpah.png`, `knheggckgoiihginacbkhaalnibhilkk.png`, and `nngceckbapebfimnlniiiahkandclblb.png`. |
| `public/images/Demo-step1.png`, `Demo-step2.png`, `Demo-step3.png` | `DemoModal.jsx`, opened from both the Vite homepage and scanner. | Scanner walkthrough. The screenshots include Chrome Web Store and third-party product artwork. Leave with Vite for the scanner asset review. |
| `src/assets/stanzin.png` | Founder portrait in `AboutUsPage.jsx`. | Migrated: resized once to `web/public/_web/img/stanzin-norzang.webp` (660×880, `cwebp -q 82 -resize 660 880 -metadata none`, 14 KB) for the fixture, and imported into Drupal as the About header image (private file). Ownership: the founder's own portrait, already published on /about since Feb 2026; the photographer's licence is for the owner to confirm. |
| `src/assets/react.svg` | No active import found. | Unused starter asset. Unclear reuse need, so leave out. |
| `public/hero-icons/README.md`, `public/images/README.md` | Old carousel icon and scanner walkthrough instructions. | Source documentation only. The hero-icons folder has no tracked images. |
| `public/_headers`, `manifest.json`, `redirects.json`, `robots.txt`, `routes-manifest.json`, `sitemap.xml` | Vite hosting, scanner install metadata, and existing route and SEO inputs. | Leave with Vite. No hosting configuration, generated route artifacts, or scanner manifest were copied. |

The copied ExtensionShield-owned PNGs are tracked with the repository's
[MIT license](../../LICENSE) and [brand guidelines](../../docs/TRADEMARK.md).
Their originals are the Git blobs at the source commit above. The comparison
used blob IDs and checked PNG dimensions
independently of filenames. The logo export script and distinct image sizes
identify the raster variants. Shared navigation and public landing pages
also use inline JSX icons and CSS. Scanner cards can load extension icons at
runtime. No separate image files were found in CSS or SCSS references. Drupal
remains the home for editorial media.

The pilot uses ExtensionShield's own light palette (the `--es-*` tokens in
`app/globals.css`): white and green-tinted neutral surfaces, the #15803d
emerald with #166534 hover and white button text, and neutral hairline borders. Only tokens a component uses are
defined; the review color (Vite's light-theme amber) styles callouts. Add the
allow and block colors from Vite's `index.css` when a component needs them.
The Next.js site is light only.

## Typography sources

Vite's `index.html` loads DM Sans with weights 100–1000 and optical sizes
9–40 in both styles, Instrument Serif in regular and italic, and JetBrains
Mono at weights 400, 500, 600, 700, and 800. `App.scss` also imports DM Sans,
and `index.css` assigns DM Sans and JetBrains Mono to the sans and mono
stacks. The inspected Vite CSS does not assign Instrument Serif to a selector.
Next.js does not ship Instrument Serif. Like the live site, it uses DM Sans
for every heading (600), body copy (400) and UI text (500), and JetBrains
Mono for code and evidence labels.

The unmodified Latin WOFF2 files come from the npm tarballs in the table
below. The original SIL Open Font License 1.1 notices are alongside the
files in `app/fonts/`. The declared weights and styles were checked against
the font tables. The CSS preserves system fallbacks for other glyphs.

| Fontsource tarball | Vendored faces | Verified axes and weights |
| --- | --- | --- |
| [`@fontsource-variable/dm-sans@5.3.1`](https://www.npmjs.com/package/@fontsource-variable/dm-sans/v/5.3.1) | `dm-sans-latin-standard-normal.woff2` (no italic: the site sets no italic text) | Weight 100–1000, optical size 9–40 |
| [`@fontsource-variable/jetbrains-mono@5.3.1`](https://www.npmjs.com/package/@fontsource-variable/jetbrains-mono/v/5.3.1) | `jetbrains-mono-latin-wght-normal.woff2` | Weight 100–800, upright |
