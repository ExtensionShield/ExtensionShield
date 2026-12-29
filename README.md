<div align="center">

<img src="web/public/extension-shield-logo.svg" alt="" width="88" height="88" />

# ExtensionShield

**One place to check an extension before you trust it.**

Open, evidence-based checks for Chrome extensions.

[![Add the Chrome extension](https://img.shields.io/badge/Add%20the-Chrome%20extension-15803d?style=for-the-badge)](https://chromewebstore.google.com/detail/extension-shield/lgfembekgpcfapeemgalpeefnlikpobd)
[![Scan on the website](https://img.shields.io/badge/Scan%20on%20the-website-25302b?style=for-the-badge)](https://extensionshield.com)

[Architecture](#architecture) · [Project map](#project-map) · [Get started](#get-started) · [Design decisions](#design-decisions) · [Contributing](#contributing)

**Guides:** [Frontend](web/README.md) · [Backend](src/README.md)

</div>

> [!TIP]
> **Start with the verdict, then read the reasons.** I'm still testing the rules and adding new ones, so ExtensionShield can raise a false alarm or miss something. A verdict on its own doesn't prove that an extension is safe or harmful.

## Download our extension manager, with built-in security

<p align="center">
<picture>
<source media="(max-width: 600px)" srcset="docs/assets/manager-phone.svg" />
<img src="docs/assets/manager.svg" width="880" alt="ExtensionShield being added to Chrome, then used, with made-up extensions. It opens from the toolbar and lists the other extensions, each with a switch and a verdict: New tab page is Blocked, PDF tool and Coupon finder are Needs review, and Tab manager is Allowed. The blocked one is switched off. Privacy shows the ones that can read every site. Pause all turns every one off, so none of them can read the checkout page opened next. Resume turns them back on." />
</picture>
</p>

To show verdicts, the extension sends the IDs of your installed extensions to extensionshield.com. The store version does this when you open it. The next version asks you first.

## Architecture

A scan runs in fixed, [typed steps](docs/adr/0007-typed-pipeline-and-scan-isolation.md). If a step returns something it shouldn't, the scan stops without a verdict instead of guessing. The scanner reads the code and never runs it, so it can't see what an extension does while it runs.

<p align="center"><a href="docs/adr/0007-typed-pipeline-and-scan-isolation.md"><img src="docs/assets/architecture.svg" width="880" alt="Current architecture. A store link from the website, installed extension IDs from the browser extension, or an uploaded CRX or ZIP start a scan. The package is hashed with SHA-256, then unpacked, and its code, manifest, permissions and store listing are read. Static analysis runs three checks: Security, Privacy and Governance. Findings are graded, a fixed decision table gives Allowed, Needs review or Blocked, and an evidence record is written. The results are a report, an optional AI summary written after the verdict, and an independent verifier. Planned: sandboxed workers, runtime and network checks, and reputation lookups." /></a></p>

**Decisions, not points.** Early versions turned findings into points and a score. When I reviewed that, [the points hid the reasons](docs/adr/0006-evidence-graded-decision-table.md#context), so evidence decides now. For each finding, we ask how sure we are and how much harm it could do. A fixed [decision table](docs/adr/0006-evidence-graded-decision-table.md#decision) turns the answers into one verdict, and the scan's [evidence record](docs/scoring/evidence-record-v1.md) traces that verdict back to what was found. AI never decides. It can only help write the summary afterwards. [See how a verdict is reached](src/README.md#how-a-verdict-is-reached).

**Made to be questioned.** Every verdict comes with its reasons. Run a scan yourself, and [a second program](docs/scoring/verifier.md) can check that the verdict follows from the evidence. It can't tell what the scanner missed, so if a verdict looks wrong, [show me](https://github.com/ExtensionShield/ExtensionShield/issues).

## Where the rules come from

**What makes ExtensionShield different is how it decides.** Every verdict comes from graded evidence and a fixed decision table, not from points. We built that ourselves, along with nearly all the Governance rules and the tests for every rule.

The Security check looks for well-known techniques, such as [stealing session cookies](https://attack.mitre.org/techniques/T1539/) and [logging key presses](https://attack.mitre.org/techniques/T1056/001/). Its first patterns came from [ThreatXtension](https://github.com/barvhaim/ThreatXtension), a similar open-source scanner ([what we use from it](docs/NOTICE)). I keep studying open-source work and new research, testing each rule and adding new ones.

<p align="center"><a href="docs/rules/register.yaml"><img src="docs/assets/check-parts.svg" width="880" alt="What goes into each check. Three equal rows: Security, Privacy and Governance. The first patterns for Security, and the tracking ID patterns for Privacy, started from open-source patterns. The other blocks were built by ExtensionShield: the privacy policy check, nearly all the Governance rules, tests for every rule, evidence grading, the decision table and the evidence record. Dashed blocks are coming next: runtime checks, network checks and more rules. Each block is a part of the check, not a count of rules." /></a></p>

## Project map

Start here. Click a part to open it.

<p align="center">
<a href="src/README.md"><img src="docs/assets/map/backend.svg" width="410" alt="Backend: The scanner and its API. Python and FastAPI" /></a>
<a href="web/README.md"><img src="docs/assets/map/frontend.svg" width="410" alt="Frontend: The website and its words. Next.js and Drupal" /></a>
<a href="packages/extension/src"><img src="docs/assets/map/extension.svg" width="410" alt="Chrome extension: Checks what you have installed. JavaScript" /></a>
<a href="docs/rules/register.yaml"><img src="docs/assets/map/rules.svg" width="410" alt="Rules: What each rule looks for, and where it came from" /></a>
</p>

Each part has its own documents:

| Part | Read more |
|---|---|
| **[Frontend guide](web/README.md)** | [How the website works](web/docs/website.md) · [Working with Drupal](web/docs/drupal.md) · [Putting it live](web/docs/deploy.md) |
| **[Backend guide](src/README.md)** | [What a scan saves](docs/scoring/evidence-record-v1.md) · [Check a verdict yourself](docs/scoring/verifier.md) · [Design decisions](#design-decisions) |
| **[Rules](docs/rules/register.yaml)** | [What every rule needs](docs/adr/0008-rules-standard.md) · [Every change to the decision engine](docs/scoring/README.md) |
| **[Chrome extension](packages/extension/src)** | The code only, for now |
| **[Setup and Docker](docs/GET_STARTED.md)** | [What runs locally and what needs the cloud](docs/OPEN_CORE_BOUNDARIES.md) |
| **[Contributing](docs/CONTRIBUTING.md)** | [Code of conduct](docs/CODE_OF_CONDUCT.md) · [Security policy](docs/SECURITY.md) |
| **[License](LICENSE)** | [Whose work this builds on](docs/NOTICE) · [Commercial use](docs/COMMERCIAL.md) · [Name and logo](docs/TRADEMARK.md) |

## Get started

This runs the website and the scanner on your own computer. You need Git, Node.js 22, Make and [uv](https://docs.astral.sh/uv/), which installs Python for you, on macOS or Linux.

<details>
<summary><b>Show the 7 steps</b></summary>

1. Get the code.

   ```bash
   git clone https://github.com/ExtensionShield/ExtensionShield.git
   cd ExtensionShield
   ```

2. Install the backend.

   ```bash
   make install
   ```

3. Install the website.

   ```bash
   cd web
   npm ci
   cd ..
   ```

4. Create your settings files.

   ```bash
   cp .env.example .env
   cp web/.env.example web/.env.local
   ```

5. Start the backend, and leave it running.

   ```bash
   make api
   ```

6. Open a second terminal in the same folder, and start the website.

   ```bash
   make web
   ```

7. Open this address in your browser, and paste a Chrome Web Store link to scan it.

   ```text
   http://localhost:3000/scan
   ```

</details>

## Design decisions

| Decision | Status |
|---|---|
| [One place decides the verdict](docs/adr/0001-scoring-governance-decision-authority.md) | In use. Its old scoring was replaced |
| [Evidence decides, not a score](docs/adr/0006-evidence-graded-decision-table.md) | In use |
| [A scan runs in fixed steps](docs/adr/0007-typed-pipeline-and-scan-isolation.md) | In use. Running scans in sandboxed workers is planned |
| [What every rule needs](docs/adr/0008-rules-standard.md) | Accepted, except the parts marked as proposed |
| [What a scan records](docs/adr/0005-scan-evidence-model.md) | Proposed |
| [Which extensions we test against](docs/adr/0003-scoring-calibration-corpus.md) | Proposed |
| [Testing with known harmful extensions](docs/adr/0004-controlled-malicious-ingestion.md) | Proposed, on hold |
| [Who owns each part of the score](docs/adr/0002-scoring-layer-ownership.md) | Replaced, kept as history |

## Contributing

You don't need to write code to help.

- **No code:** scan an extension you know well and [tell me if the verdict looks wrong](https://github.com/ExtensionShield/ExtensionShield/issues), suggest something it should check, or share the project with someone who installs a lot of extensions.
- **Code:** pick an [issue](https://github.com/ExtensionShield/ExtensionShield/issues), add a test or improve a rule. [Contributing](docs/CONTRIBUTING.md) shows you how.
- **Security problem:** please report it [privately](docs/SECURITY.md).

## License

The code in this repository is [MIT licensed](LICENSE), so use it, learn from it and build on it. Thanks to everyone whose open-source work it builds on, and to everyone who has helped since.

<sub>Chrome is a trademark of Google LLC. ExtensionShield is an independent project and is not affiliated with Google.</sub>
