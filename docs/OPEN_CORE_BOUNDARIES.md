# Open-Core Boundaries

ExtensionShield is **open-core**: the scanner, local API, and local analysis are **MIT-licensed** and fully functional without any cloud. Cloud features (auth, history, team dashboards, community queue, the Careers form) are **gated** and disabled by default.

---

## Table of contents

- [OSS vs Cloud](#oss-vs-cloud)
- [Cloud endpoints in OSS mode](#cloud-endpoints-in-oss-mode)
- [Where the code lives](#where-the-code-lives)
- [Configuration](#configuration)
- [Decision policy](#decision-policy)
- [Summary](#summary)

---

## OSS vs Cloud

| Mode | Default | What runs |
|------|---------|-----------|
| **OSS** (`EXTSHIELD_MODE=oss`) | Yes | Scanner, local API, SQLite, report UI. No cloud calls. |
| **Cloud** (`EXTSHIELD_MODE=cloud`) | No | All of the above + Supabase, auth, history, telemetry admin, community queue, the Careers form. |

---

## Cloud endpoints in OSS mode

<details>
<summary><strong>What happens when you call cloud-only routes in OSS?</strong></summary>

When running in OSS mode, **cloud-only API routes return HTTP 501** with a JSON body:

```json
{"detail": {"error": "not_implemented", "feature": "<name>", "mode": "oss"}}
```

They do **not** run cloud logic or call Supabase. The boundary is enforced in code (e.g. `require_cloud_dep("feature_name")` on FastAPI routes).

Examples of gated features: user history, karma, telemetry summary, review queue, the Careers form. Scan, report, feedback, and health endpoints work in both modes.
</details>

---

## Where the code lives

Both sides live in `src/extension_shield/`; there is no separate package.

| Side | Code |
|------|------|
| **Core** | Decision table (`scoring/`), signal pack (`governance/signal_pack.py`, `governance/signal_extractor.py`), analyzers (`core/analyzers/`), workflow, the scan, report and feedback routes, and SQLite storage (`Database` in `api/database.py`) |
| **Cloud** | Supabase JWT checks (`api/supabase_auth.py`), Supabase storage (`SupabaseDatabase` in `api/database.py`, used when `DB_BACKEND=supabase`), and the routes in `api/main.py` that declare `dependencies=[require_cloud_dep("...")]` |

Supabase migrations and cloud admin scripts are not part of this repository.

---

## Configuration

| Layer | Key | Notes |
|-------|-----|--------|
| **Backend** | `EXTSHIELD_MODE` | Default `oss`. Optional: `AUTH_ENABLED`, `HISTORY_ENABLED`, `TELEMETRY_ENABLED`, `CAREERS_ENABLED`. See `.env.example` and `src/extension_shield/utils/mode.py`. |
| **Website** | `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY` | Empty by default: sign-in is off and the scanner works without it. See `web/.env.example`. |

---

Careers defaults to enabled in cloud mode and disabled in OSS mode. Set `CAREERS_ENABLED` to override that default. Existing deployments can migrate `ENTERPRISE_FORMS_ENABLED` to `CAREERS_ENABLED` and `ENTERPRISE_FROM_EMAIL` to `CAREERS_FROM_EMAIL`. The old variables are read only when the corresponding Careers setting is unset. Use `EXTSHIELD_MODE=cloud` for new hosted configurations. `enterprise` is a legacy alias for the same cloud mode.

## Decision policy

How a verdict is reached is part of the open-source core. These stay MIT-licensed and in this repository:

| Part | Where |
|------|-------|
| The decision architecture: evidence grading, assessments, the verdict rows and `resolve()` | `src/extension_shield/scoring/` and [ADR 0006](adr/0006-evidence-graded-decision-table.md) |
| The default policy document | `POLICY` in `src/extension_shield/scoring/decision_table.py` |
| The claim registry | The `claims`, `sources` and `rulepack` sections of the default policy document |

Anyone can read the policy a verdict was decided under, run it locally and reproduce the verdict from the same evidence. A decision records the version and hash of its policy document.

Commercial services remain separate. They are services built around the core, such as hosting, accounts, history and team features. No part of the decision architecture, the default policy document or the claim registry is withheld for them.

Recorded as owner decision D7 on 2026-12-08 in the [decision-table migration plan](scoring/decision-table-migration.md).

---

## Summary

- **OSS** = everything you need to run and verify the trust layer locally; no cloud required.
- **Cloud** = optional hosted product (ExtensionShield Cloud) using the same codebase with Supabase and extra features; those features return 501 when the app is run in OSS mode.

For full setup and configuration options, see [GET_STARTED.md](GET_STARTED.md).
Back to [README](../README.md).
