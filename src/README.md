<div align="center">

<img src="../web/public/extension-shield-logo.svg" alt="" width="72" height="72" />

# ExtensionShield Backend

The scanner and API behind every ExtensionShield report.

**Python 3.11+** · **FastAPI** · **Semgrep** · **SQLite or Supabase**

[Architecture](#architecture) · [Design decisions](#design-decisions) · [How a verdict is reached](#how-a-verdict-is-reached) · [Security](#security) · [Project map](#project-map) · [Get started](#get-started) · [Troubleshooting](#troubleshooting)

**Go to:** [Main README](../README.md) · [Frontend guide](../web/README.md)

</div>

## Architecture

<p align="center"><img src="../docs/assets/backend/scan-map.svg" width="880" alt="The path of one scan. A store link, or a CRX or ZIP file, reaches the API, built with FastAPI. First, Collect: fetch the store page and the package, identify the package by its SHA-256 before opening it, and unpack it within limits on size and files. Next, Analyze: four analyzers run side by side, on permissions, on code with Semgrep rules, on packed or scrambled files, and on outside data from chrome-stats.com, which needs a key. Then, Decide, with no AI: gates and rule packs ask their questions, evidence is graded, and one table gives one verdict. Last, Record, after the verdict: an optional AI summary, the evidence record sealed with hashes, and the report, which is saved to SQLite locally or Supabase online for the API to serve. An independent verifier can work out the verdict again from the sealed record, sharing no code with the scanner." /></p>

- **Reading, never running.** The scanner opens the package and reads its files. It never runs the extension, so it can't see what one does while it runs.
- **Who calls it.** The [frontend](../web/README.md) and the [Chrome extension](../packages/extension/src) start scans and read reports through [`api/`](extension_shield/api). Nothing about how a page looks lives here.
- **Three layers.** Security, Privacy and Governance each get their own result. The verdict comes from those three.
- **Three verdicts.** Allowed, Needs review or Blocked, always with the reasons.

<details>
<summary><b>Every step, with the code behind it</b></summary>

[`pipeline/steps.py`](extension_shield/pipeline/steps.py) lists the steps, and [`pipeline/coordinator.py`](extension_shield/pipeline/coordinator.py) runs them.

| Step | What happens | Code |
| --- | --- | --- |
| Route | Works out if it got a store link, an extension ID or a file | [`workflow/nodes.py`](extension_shield/workflow/nodes.py) |
| Store page | Reads what the developer says about the extension | [`core/store_page.py`](extension_shield/core/store_page.py) |
| Package | Downloads it, hashes it, then unpacks it | [`core/store_download.py`](extension_shield/core/store_download.py), [`core/intake.py`](extension_shield/core/intake.py) |
| Manifest | Reads what the extension asks for | [`core/manifest_reader.py`](extension_shield/core/manifest_reader.py) |
| Analyzers | Runs the four analyzers side by side | [`core/extension_analyzer.py`](extension_shield/core/extension_analyzer.py) |
| Privacy | Describes what the extension could do with data | [`core/privacy_compliance_analyzer.py`](extension_shield/core/privacy_compliance_analyzer.py) |
| Listing lookup | Tries the store page again if the first read failed | [`workflow/nodes.py`](extension_shield/workflow/nodes.py) |
| Decision | Asks the rules, grades the evidence and gives the verdict | [`workflow/governance_nodes.py`](extension_shield/workflow/governance_nodes.py), [`scoring/decision.py`](extension_shield/scoring/decision.py) |
| Summary | Writes the optional AI text, for store scans only | [`core/narration.py`](extension_shield/core/narration.py) |
| Cleanup | Seals the evidence record and deletes the download. The unpacked files stay, so the report can show them | [`governance/evidence_record.py`](extension_shield/governance/evidence_record.py) |

</details>

## Design decisions

Each decision opens the document that explains it. The code is linked next to the reason.

| Decision | Why |
| --- | --- |
| [Evidence, not a score](../docs/adr/0006-evidence-graded-decision-table.md#4-evidence-basis) | A number hides its reasons. Each finding is [graded](extension_shield/scoring/decision_table.py) by how strong its evidence is |
| [One place decides](../docs/adr/0001-scoring-governance-decision-authority.md#1-one-final-decision-authority) | Every new verdict comes from [one function](extension_shield/scoring/decision.py), so two parts of the code can't disagree |
| [Missing isn't clean](../docs/adr/0006-evidence-graded-decision-table.md#7-verdict-rows) | If [some code couldn't be read](extension_shield/scoring/coverage.py), the best an extension can get is Needs review |
| [Every rule has a harmless twin](../docs/adr/0008-rules-standard.md#26-the-twin-test) | Each rule is [tested](../tests/rules) on a bad example and on harmless code that looks like it |
| [Plain Python steps](../docs/adr/0007-typed-pipeline-and-scan-isolation.md#4-the-typed-coordinator) | [A small coordinator](extension_shield/pipeline/coordinator.py) of our own replaced a workflow framework. It's easier to read, test and explain |
| [AI never decides](../docs/adr/0007-typed-pipeline-and-scan-isolation.md#8-narration-and-private-uploads-implemented-i1) | It can only [write a summary](extension_shield/core/narration.py) after the verdict. It's told what was found, not shown the code |
| [A second program can check it](../docs/adr/0007-typed-pipeline-and-scan-isolation.md#10-independent-verification-implemented-i6) | [The verifier](../tools/verifier) works out the verdict again, sharing no code with the scanner |

See [which decisions are in use and which are proposed](../README.md#design-decisions).

## How a verdict is reached

Everything we find gets one of three grades.

| Grade | What it means | For example |
| --- | --- | --- |
| **Note** | Good to know. On its own, it doesn't change the verdict | No privacy policy was found |
| **Concern** | Someone should take a closer look | The code reads the page, then sends that data out |
| **Violation** | Serious enough to block | The code matches a pattern used to intercept logins |

To choose the grade, we ask two questions: **how sure are we**, and **how much harm could it do?** The most serious grade decides. If we couldn't check something, we say so instead of guessing.

The picture follows four examples, from what was found to the verdict.

<p align="center"><img src="../docs/assets/backend/verdict.svg" width="880" alt="How a verdict is reached, in three steps. First, each finding gets a grade from how sure we are, meaning how strong the evidence is, and how much harm it could do, from critical, high and moderate to low. A note is good to know, a concern needs a closer look, and a violation is serious enough to block. Something only declared, in the manifest or store page, starts as a note. A pattern in code starts as a concern for critical and high harm, and is a note for moderate and low harm. These are the starting grades, and a recorded exception can raise one. Today every critical pattern has an exception that raises it to a violation. A traced data flow, followed from a read to a send, is a violation for critical harm, a concern for high and moderate harm, and a note for low harm. Something that couldn’t be checked gets no grade and is kept as a gap. Second, Security, Privacy and Governance each keep their strongest grade. Third, the first line that fits decides, from top to bottom: a violation in any of the three gives Blocked, a concern in any of the three gives Needs review, a gap gives Needs review, and nothing above a note gives Allowed. Allowed means these checks found nothing that needs review, not that an extension is safe. Four examples follow the steps. A small warning in the code is only a note, so Allowed. Code that reads the page and then sends that data out is a concern, so Needs review. One file that couldn’t be read is a gap, so Needs review. Code that matches a pattern used to intercept logins is a violation, so Blocked."></p>

**Where each part comes from**

| In the picture | Read more |
| --- | --- |
| Grade | [The grades](../docs/adr/0006-evidence-graded-decision-table.md#5-grading-and-grants), in [`decision_table.py`](extension_shield/scoring/decision_table.py) |
| A raised grade | [Recorded exceptions](../docs/adr/0008-rules-standard.md#4-grants-that-exist-today) |
| Couldn't be checked | [How gaps are found](extension_shield/scoring/coverage.py) |
| Decide | [The verdict rows](../docs/adr/0006-evidence-graded-decision-table.md#7-verdict-rows), in [`decision.py`](extension_shield/scoring/decision.py) |
| Allowed | [What reading code can't prove](../docs/adr/0008-rules-standard.md#27-what-static-analysis-can-prove) |

<details>
<summary><b>The same rules as tables</b></summary>

**1. Each finding gets a grade.** It depends on how strong the evidence is, and how much harm the finding could mean.

| Evidence | Critical | High | Moderate | Low |
| --- | --- | --- | --- | --- |
| Declared, in the manifest or store page | Note | Note | Note | Note |
| Pattern in code | Concern | Concern | Note | Note |
| Traced data flow | Violation | Concern | Concern | Note |

These are the starting grades. Some findings have a recorded exception that raises theirs. Today every critical one does, so a critical pattern in code counts as a violation. A note is recorded, but doesn't change the verdict.

**2. The first line that fits decides.** Security, Privacy and Governance each keep their strongest grade, then they're read together from top to bottom.

| What was found | Verdict |
| --- | --- |
| A violation in any of the three | **Blocked** |
| A concern in any of the three | **Needs review** |
| Some code couldn't be checked | **Needs review** |
| Nothing above a note | **Allowed** |

A violation is checked first, so a gap somewhere else can't soften it.

</details>

## Security

Whoever wrote the extension controls every file in it, so the scanner treats all of it as hostile. The links open the code behind each guard.

| Where | What protects it |
| --- | --- |
| The package | [Hashed with SHA-256](extension_shield/core/intake.py) before anything opens it, and hashed again before unpacking |
| Unpacking | [Limits on file count and size](extension_shield/utils/extension.py). A package with a file that points outside its folder is refused |
| The code | Read, never run. Semgrep starts with [a short, fixed environment](extension_shield/core/analyzers/sast.py), without the API's keys |
| Store pages and downloads | Only from [listed hosts](extension_shield/utils/http_safety.py). Private addresses are refused, and every redirect is checked again |
| AI | Every call needs [a permit](extension_shield/llm/clients/permit.py), and only a store scan gets one. A private upload never does |
| Logs | Errors are logged by [type and place](extension_shield/utils/log_safety.py), never with text from the package |

**Next:** running the analysis in a locked-down process. The [launcher and its self-test](extension_shield/worker) are built, but no scan uses them yet.

Found a security problem? Please [report it privately](../docs/SECURITY.md).

## Project map

Everything here is inside `src/extension_shield`. Click a card to open it.

<p>
<a href="extension_shield/api"><img src="../docs/assets/backend/api.svg" width="280" alt="api/: Every address the site calls, and where results are saved" /></a>
<a href="extension_shield/pipeline"><img src="../docs/assets/backend/pipeline.svg" width="280" alt="pipeline/: The list of steps, and what runs them" /></a>
<a href="extension_shield/workflow"><img src="../docs/assets/backend/workflow.svg" width="280" alt="workflow/: What each step does, from the link to the record" /></a>
<a href="extension_shield/core"><img src="../docs/assets/backend/core.svg" width="280" alt="core/: Downloads, analyzers and the text of the report" /></a>
<a href="extension_shield/governance"><img src="../docs/assets/backend/governance.svg" width="280" alt="governance/: Rule packs, the facts they read and the evidence record" /></a>
<a href="extension_shield/scoring"><img src="../docs/assets/backend/scoring.svg" width="280" alt="scoring/: Grades the evidence and gives the verdict" /></a>
<a href="extension_shield/config"><img src="../docs/assets/backend/config.svg" width="280" alt="config/: The code rules, and lists of sensitive sites" /></a>
<a href="extension_shield/llm"><img src="../docs/assets/backend/llm.svg" width="280" alt="llm/: The optional AI summary, and what checks it" /></a>
<a href="extension_shield/worker"><img src="../docs/assets/backend/worker.svg" width="280" alt="worker/: A locked-down process, built but not in use yet" /></a>
</p>

Shared helpers are in [`utils/`](extension_shield/utils), and the notes on each Chrome permission are in [`data/`](extension_shield/data).

**Outside that folder**

<p>
<a href="../docs/rules"><img src="../docs/assets/backend/docs-rules.svg" width="280" alt="docs/rules/: Every rule, where it came from and what it can do" /></a>
<a href="../tests"><img src="../docs/assets/backend/tests.svg" width="280" alt="tests/: Tests for the API, the rules and every kind of verdict" /></a>
<a href="../tools/verifier"><img src="../docs/assets/backend/tools-verifier.svg" width="280" alt="tools/verifier/: Checks a verdict without the scanner’s code" /></a>
</p>

**Documents**

Each topic opens the right part of a document, next to the code it describes.

| Topic | Code |
| --- | --- |
| [How a scan runs](../docs/adr/0007-typed-pipeline-and-scan-isolation.md#2-current-architecture-implemented) | [`pipeline/`](extension_shield/pipeline), [`workflow/`](extension_shield/workflow) |
| [How a package is identified](../docs/adr/0007-typed-pipeline-and-scan-isolation.md#5-package-identity-and-provenance-implemented-i4) | [`core/intake.py`](extension_shield/core/intake.py) |
| [What every rule needs](../docs/adr/0008-rules-standard.md) | [`config/`](extension_shield/config), [`governance/rulepacks/`](extension_shield/governance/rulepacks) |
| [Adding a rule](../docs/adr/0008-rules-standard.md#210-adding-a-rule) | [`register.yaml`](../docs/rules/register.yaml), [`tests/rules/`](../tests/rules) |
| [What a scan saves](../docs/scoring/evidence-record-v1.md) | [`evidence_record.py`](extension_shield/governance/evidence_record.py) |
| [Checking a verdict yourself](../docs/scoring/verifier.md) | [`tools/verifier/`](../tools/verifier) |
| [The locked-down process, planned](../docs/adr/0007-typed-pipeline-and-scan-isolation.md#12-workers-and-proof-of-isolation-proposed-i9-and-i10) | [`worker/`](extension_shield/worker) |
| [What runs locally and what needs the cloud](../docs/OPEN_CORE_BOUNDARIES.md) | [`utils/mode.py`](extension_shield/utils/mode.py) |
| [Every change to the decision engine](../docs/scoring/README.md) | [`tools/parity.py`](../tools/parity.py) |

<details>
<summary><b>I want to change something. Where do I look?</b></summary>

| To change | Look in |
| --- | --- |
| What the scanner looks for in code | [`config/custom_semgrep_rules.yaml`](extension_shield/config/custom_semgrep_rules.yaml) |
| Rules that follow data through the code | [`docs/rules/reads_and_sends.yaml`](../docs/rules/reads_and_sends.yaml) for what they read and where it goes, [`config/flow_semgrep_rules.yaml`](extension_shield/config/flow_semgrep_rules.yaml) for the rest, [`config/password_flow_semgrep_rules.yaml`](extension_shield/config/password_flow_semgrep_rules.yaml) for the rule for the value of a password field, [`config/trial_flow_semgrep_rules.yaml`](extension_shield/config/trial_flow_semgrep_rules.yaml) for the rules on trial |
| Rules about store policy and declarations | [`governance/rulepacks/`](extension_shield/governance/rulepacks) |
| Checks that put several findings together | [`scoring/gates.py`](extension_shield/scoring/gates.py) |
| How much a finding counts | [`scoring/decision_table.py`](extension_shield/scoring/decision_table.py) |
| The order of the steps | [`workflow/nodes.py`](extension_shield/workflow/nodes.py), where each step names the next |
| An API address | [`api/main.py`](extension_shield/api/main.py) |
| Settings | [`core/config.py`](extension_shield/core/config.py) and [`.env.example`](../.env.example) |

Changing a rule or a grade can change verdicts, so read [what every rule needs](../docs/adr/0008-rules-standard.md) first.

</details>

## Get started

Three short chapters, written for macOS and Linux. You don't need an account or any keys.

<details>
<summary><b>Chapter 1: Run the backend</b></summary>

You need [Git](https://git-scm.com/downloads), Make and [uv](https://docs.astral.sh/uv/getting-started/installation/), which installs Python for you.

1. Get the code.

   ```bash
   git clone https://github.com/ExtensionShield/ExtensionShield.git
   ```

2. Go to its folder.

   ```bash
   cd ExtensionShield
   ```

3. Install the scanner and Semgrep.

   ```bash
   make install
   ```

4. Start the backend, and leave it running.

   ```bash
   make api
   ```

**You should see** a page listing every API address at **http://localhost:8007/docs**.

</details>

<br />

<details>
<summary><b>Chapter 2: Scan an extension</b></summary>

Let's scan ours. Open a second terminal in the same folder.

1. Start the scan.

   ```bash
   curl http://localhost:8007/api/scan/trigger \
     -H "Content-Type: application/json" \
     -d '{"url": "https://chromewebstore.google.com/detail/lgfembekgpcfapeemgalpeefnlikpobd"}'
   ```

2. Ask if it's finished. Repeat this until `status` says `completed`.

   ```bash
   curl http://localhost:8007/api/scan/status/lgfembekgpcfapeemgalpeefnlikpobd
   ```

3. Open the report in your browser: **http://localhost:8007/api/scan/report/lgfembekgpcfapeemgalpeefnlikpobd**

**You should see** a PDF with the verdict and the reasons for it.

**Now try it:** scan an extension you use. Swap in its ID, the 32 letters in its store link.

Want the full website too? [Connect the frontend](../web/README.md#get-started).

</details>

<br />

<details>
<summary><b>Chapter 3: Check the verdict yourself</b></summary>

You don't have to trust the scanner. The verifier is a separate program that works out the verdict again from the saved evidence. You also need [Node.js 22](https://nodejs.org).

1. Run it on the scan from Chapter 2.

   ```bash
   node tools/verifier/cli.js extensions_storage/lgfembekgpcfapeemgalpeefnlikpobd_results.json
   ```

**You should see** `"result":"agree"`, followed by the verdict it worked out.

It checks that the verdict follows from the evidence. It can't tell whether the scanner missed something. [What it checks](../docs/scoring/verifier.md).

</details>

## Troubleshooting

| What you see | What to do |
| --- | --- |
| "address already in use" | Something else is using port 8007. Stop it, then run `make api` again |
| "Scan results not found" | The scan hasn't finished, or hasn't started. Check its status |
| "SAST scan failed or was incomplete" | The code couldn't be checked. Run `make install` again, restart the backend and scan again |
| Needs review, and coverage isn't complete | Some code couldn't be read. The report says what was missing |
| `not_implemented`, error 501 | That feature needs [cloud mode](../docs/GET_STARTED.md#enabling-cloud-mode) |
| No AI summary | It's optional. Set a provider in [`.env`](../.env.example) to turn it on |

Still stuck? [Open an issue](https://github.com/ExtensionShield/ExtensionShield/issues) and say what you saw.

## Contributing

New here? Read [how to contribute](../docs/CONTRIBUTING.md), then pick an [issue](https://github.com/ExtensionShield/ExtensionShield/issues).

<details>
<summary><b>Before you open a pull request: three checks</b></summary>

Run these from the main `ExtensionShield` folder.

1. Check the code style.

   ```bash
   make lint
   ```

2. Run the tests.

   ```bash
   make test
   ```

3. Check that the verifier still agrees.

   ```bash
   node --test tools/verifier/test/*.test.js
   ```

If your change can move a verdict, say so in the pull request, with an example from before and after.

</details>
