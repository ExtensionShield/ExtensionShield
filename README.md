<div align="center">

<img src="web/public/extension-shield-logo.svg" alt="" width="88" height="88" />

# ExtensionShield

**One place to check an extension before you trust it.**

Open, evidence-based checks for Chrome extensions.

[![Add the Chrome extension](https://img.shields.io/badge/Add%20the-Chrome%20extension-15803d?style=for-the-badge)](https://chromewebstore.google.com/detail/extension-shield/lgfembekgpcfapeemgalpeefnlikpobd)
[![Scan on the website](https://img.shields.io/badge/Scan%20on%20the-website-25302b?style=for-the-badge)](https://extensionshield.com)

</div>

> [!IMPORTANT]
> **I'm actively building this.** Rules are still being tested and added, so expect some false alarms, and some things it can't catch yet. Use a verdict as a starting point, not as proof that an extension is safe or harmful.

## The story

An extension can be fine on the day you install it and change later. In December 2024, a trusted one was hijacked and [updated with code that could steal passwords and session tokens](https://techcrunch.com/2024/12/27/cyberhaven-says-it-was-hacked-to-publish-a-malicious-update-to-its-chrome-extension), as TechCrunch reported. Browsers set to update it automatically installed it on their own.

<p align="center"><img src="docs/assets/why.svg" width="880" alt="Animated illustration in four moments. You install an extension and it does its job. Later it updates itself, with new code behind the same icon. The new code reads the page you have open: session cookie, email and password. It sends them to someone else's server and you see nothing." /></p>

I wanted a simple way to look inside an extension before trusting it, so I started building one.

I build and maintain it myself. Students from colleges and high schools help me test it by taking part in controlled hackathons. What they find shows me where the checks fall short, and I use that to improve them.

AI has made it much easier to build an extension, good or bad, so the checks have to keep improving too. I use AI agents to help me, with guardrails: automated tests run on every pull request, and I decide what gets merged.

After almost a year of building and research, I chose a [typed design](docs/adr/0007-typed-pipeline-and-scan-isolation.md) for the scanner. In plain words, a scan runs in fixed steps, and if a step returns something it shouldn't, the scan stops without a verdict instead of guessing. Verdicts now come from graded evidence instead of a score, every rule has its own tests, and AI has no say in the verdict.

My goal is a platform that helps keep people safe. That's why it's free and open source under the [MIT license](LICENSE): anyone can see how it decides, question it, and help make it better.

## What it does

Paste a Chrome Web Store link, and it checks three things: what the code could do, what it can access, and whether that matches what the developer says.

<p align="center"><img src="docs/assets/verdict-flow.svg" width="880" alt="Animated illustration, not a real scan: four made-up extensions take turns going from a store link, through the Security, Privacy and Governance checks, to a verdict of Allowed, Needs review or Blocked." /></p>

You get one of three answers, with the evidence behind it:

| Verdict | What it means |
|---|---|
| <img src="docs/assets/verdict-allowed.svg" width="132" height="28" alt="Allowed" /> | These checks found nothing that needs review. |
| <img src="docs/assets/verdict-review.svg" width="132" height="28" alt="Needs review" /> | Something is worth a look, or a file couldn't be read. |
| <img src="docs/assets/verdict-blocked.svg" width="132" height="28" alt="Blocked" /> | A strong warning sign. Read the evidence before you install. |

Want to check everything you already have? The [Chrome extension](https://chromewebstore.google.com/detail/extension-shield/lgfembekgpcfapeemgalpeefnlikpobd) can do that. If you allow it, it sends the IDs of your installed extensions to extensionshield.com.

## How it works

It reads the code and never runs it. Stronger evidence counts for more, and a fixed [decision table](docs/adr/0006-evidence-graded-decision-table.md) gives the verdict. AI never decides. It can only help write the summary afterwards.

<p align="center"><a href="docs/adr/0007-typed-pipeline-and-scan-isolation.md"><img src="docs/assets/architecture.svg" width="880" alt="Current architecture. A store link from the website, installed extension IDs from the browser extension, or an uploaded CRX or ZIP start a scan. The package is hashed with SHA-256, then unpacked, and its code, manifest, permissions and store listing are read. Static analysis runs three checks: Security, Privacy and Governance. Findings are graded, a fixed decision table gives Allowed, Needs review or Blocked, and an evidence record is written. The results are a report, an optional AI summary written after the verdict, and an independent verifier. Planned: sandboxed workers, runtime and network checks, and reputation lookups." /></a></p>

It can't see what an extension does while it runs. That's the next layer I want to build.

**Details:** [How evidence is graded](docs/adr/0006-evidence-graded-decision-table.md#4-evidence-basis) · [Pipeline](docs/adr/0007-typed-pipeline-and-scan-isolation.md) · [Evidence record](docs/scoring/evidence-record-v1.md) · [Verifier](docs/scoring/verifier.md)

## Where the rules come from

The Security check looks for well-known techniques, such as [stealing session cookies](https://attack.mitre.org/techniques/T1539/) and [logging key presses](https://attack.mitre.org/techniques/T1056/001/). Its first patterns came from [ThreatXtension](https://github.com/barvhaim/ThreatXtension). I'm testing each one and adding rules of my own.

Nearly all the Governance rules, and the way evidence becomes a verdict, were built here.

<p align="center"><a href="docs/rules/register.yaml"><img src="docs/assets/check-parts.svg" width="880" alt="What goes into each check. Three equal rows: Security, Privacy and Governance. The first patterns for Security, and the tracking ID patterns for Privacy, started from open-source patterns. The other blocks were built by ExtensionShield: the privacy policy check, nearly all the Governance rules, tests for every rule, evidence grading, the decision table and the evidence record. Dashed blocks are coming next: runtime checks, network checks and more rules. Each block is a part of the check, not a count of rules." /></a></p>

## The decisions behind it

I write down the bigger choices with the reasons for them, so you can check my thinking.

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

## Find your way

| Part | Where |
|---|---|
| The scanner and its API | [`src/extension_shield/`](src/extension_shield) |
| The rules | [`docs/rules/register.yaml`](docs/rules/register.yaml) |
| The website, and Drupal for its text | [`web/`](web/README.md) |
| The Chrome extension | [`packages/extension/src/`](packages/extension/src) |

## Help out

You don't need to write code to help.

- **No code:** scan an extension you know well and [tell me if the verdict looks wrong](https://github.com/ExtensionShield/ExtensionShield/issues), suggest something it should check, or share the project with someone who installs a lot of extensions.
- **Code:** pick an [issue](https://github.com/ExtensionShield/ExtensionShield/issues), add a test or improve a rule. [Contributing](docs/CONTRIBUTING.md) shows you how.
- **Security problem:** please report it [privately](docs/SECURITY.md).

<details>
<summary><b>Run it on your own computer</b></summary>

<br />

You need Python 3.11+, Node.js 22, Make and [uv](https://docs.astral.sh/uv/), on macOS or Linux. There's also a [Docker setup](docs/GET_STARTED.md#docker).

```bash
git clone https://github.com/ExtensionShield/ExtensionShield.git
cd ExtensionShield
make install && (cd web && npm ci)
cp .env.example .env && cp web/.env.example web/.env.local

# terminal 1
uv run uvicorn extension_shield.api.main:app --port 8007

# terminal 2, then open http://localhost:3000
make web
```

Then paste a Chrome Web Store link to scan it. Scanning your own CRX or ZIP file from the page isn't ready yet. More in [Get Started](docs/GET_STARTED.md).

</details>

## Thanks and license

Thanks to everyone whose open-source work this project builds on, and to everyone who has helped since. The [NOTICE](docs/NOTICE) lists whose work it is and what comes from it.

The code in this repository is [MIT licensed](LICENSE), so use it, learn from it and build on it.

<sub>Chrome is a trademark of Google LLC. ExtensionShield is an independent project and is not affiliated with Google.</sub>
