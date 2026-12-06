# Hotwash

Hotwash turns Markdown and Mermaid incident response playbooks into interactive
flowcharts. Start a run from a playbook, record decisions and evidence on its
steps, then export the run as a report or a JSON evidence record.

Wazuh alerts can start runs or enter a suggestion queue for analyst review. With
TheHive configured, Hotwash can look for candidate case and run matches for a
Wazuh SHA-256 finding and read case observables, comments, and Cortex analyzer
jobs. Analysts verify candidate matches before treating them as findings.

```mermaid
flowchart LR
    A[Signed Wazuh alert] --> B[Ingest API verifies signature]
    B --> C{Mapping rules and cooldown}
    C -->|Auto| R[Playbook run with alert context]
    C -->|Suggest| S[Pending suggestion]
    C -->|Off, mismatch, or cooldown| L[Logged outcome]
    S -->|Accept| R
    S -->|Dismiss| D[Dismissed suggestion]
```

[Ingest and mapping reference](docs/WAZUH-INGEST.md) ·
[TheHive integration](docs/THEHIVE-INTEGRATION.md)

## Install and run

These stack instructions use current source from `main`. The latest tagged stack
release is [v0.2.2](https://github.com/lidless-labs/hotwash/releases/tag/v0.2.2).
CI runs Python 3.12 and Node.js 22. The MCP package requires Node.js 20 or later.

```bash
git clone https://github.com/lidless-labs/hotwash.git
cd hotwash
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
read -r -s -p 'Hotwash API key: ' HOTWASH_API_KEY
export HOTWASH_API_KEY
.venv/bin/uvicorn api.main:app --port 8000
```

Run the web app in a second terminal from the repository root.

```sh
npm --prefix web ci
npm --prefix web run dev -- --host localhost
```

Open the address printed by Vite on port 5177. The editor parses and previews
playbooks in the browser. Runs, shared storage, and integrations use the API
on port 8000.

## Configure

- Set `HOTWASH_API_KEY` in the API process environment and enter the same key in
  the web app's settings to connect to the API.
- For a separate deployment, set `VITE_API_URL` at web build time and add the web
  origin to the API's `HOTWASH_CORS_ORIGINS` list.
- Configure TheHive as an integration in Hotwash and give each Wazuh ingest
  mapping its own signing secret.

[Configuration reference](docs/CONFIGURATION.md)

## Components

| Path | Role |
| --- | --- |
| [`api/`](api/) | FastAPI service with SQLite storage, playbook parsing, run state, reports, and integration routes |
| [`web/`](web/) | React and Vite editor, playbook library, flowchart, run workspace, and suggestion queue |
| [`mcp/`](mcp/) | TypeScript Model Context Protocol server that calls the Hotwash REST API |

[Workspace screenshot](docs/screenshots/workspace-overview.png) ·
[Playbook screenshot](docs/screenshots/wazuh-playbook-flowchart.png)

## MCP server

The npm registry publishes [`hotwash-mcp@0.3.0`](https://registry.npmjs.org/hotwash-mcp/0.3.0).
Configure your MCP client to launch this command over stdio
with `HOTWASH_API_KEY` set in the server environment. Set `HOTWASH_URL` if the API
runs elsewhere. This version exposes 10 tools for playbooks, runs, artifacts,
and suggestions, including state-changing tools that use the upstream API key's
permissions.

```sh
npx -y hotwash-mcp@0.3.0
```

### Build from main

```sh
npm --prefix mcp ci
npm --prefix mcp run build
node mcp/dist/index.js
```

The source build starts in read-only stdio mode. Add `--http` to use
Streamable HTTP at `/mcp`. HTTP defaults to loopback on port 3118 and requires a
dedicated bearer token. Pass `HOTWASH_API_KEY` to the server process for upstream
API calls.

| Environment variable | Setting on main |
| --- | --- |
| `HOTWASH_URL` | API base URL. Defaults to port 8000 on localhost. |
| `HOTWASH_API_KEY` | Upstream API key sent in the `X-API-Key` header. |
| `HOTWASH_TIMEOUT` | Upstream request timeout in seconds. Defaults to 30. |
| `HOTWASH_MCP_HTTP_HOST`, `HOTWASH_MCP_HTTP_PORT` | HTTP listener address and port. |
| `HOTWASH_MCP_HTTP_TOKEN` | HTTP bearer token of at least 32 characters, distinct from the upstream credentials. |
| `HOTWASH_MCP_ALLOW_MUTATIONS` | Set to `true` to register write tools on authenticated loopback HTTP. |
| `HOTWASH_MCP_ANALYZER_ALLOWLIST` | Comma-separated `Name=WorkerId` pairs for Cortex. An empty list permits no launches. |
| `HOTWASH_MCP_MAX_RESPONSE_BYTES`, `HOTWASH_MCP_MAX_EXPORT_BYTES` | Response and evidence export limits. Defaults are 5 MiB and 256 KiB, respectively. |

### Tools on main

The server registers 13 read tools by default. Write-enabled HTTP adds 12 for
a total of 25.

| Area | Read | Write |
| --- | --- | --- |
| Playbooks | `hotwash_list_playbooks`, `hotwash_get_playbook` | `hotwash_create_playbook`, `hotwash_update_playbook` |
| Runs and evidence | `hotwash_list_runs`, `hotwash_query_run`, `hotwash_get_run_report`, `hotwash_export_run` | `hotwash_start_run`, `hotwash_advance_step`, `hotwash_attach_artifact`, `hotwash_cancel_run` |
| Suggestions | `hotwash_list_suggestions` | `hotwash_accept_suggestion`, `hotwash_dismiss_suggestion` |
| Findings and cases | `hotwash_check_finding`, `hotwash_list_cases`, `hotwash_get_case`, `hotwash_list_case_observables`, `hotwash_list_case_comments` | `hotwash_create_case`, `hotwash_add_case_observable`, `hotwash_add_case_comment` |
| Analyzers | `hotwash_get_analyzer_job` | `hotwash_run_analyzer` |

[MCP transport and tools reference](mcp/README.md)

## Safety

- Use `HOTWASH_READ_ONLY_API_KEY` for clients that only need to read from the API.
  Set `HOTWASH_READ_ONLY=true` to limit all API keys to read scope. Wazuh webhooks
  authenticate separately with a mapping ID and an HMAC signature.
- On main, enabling MCP writes requires an authenticated HTTP listener bound to
  loopback and an upstream key with write access. Stdio registers read tools
  only. HTTP startup rejects a non-loopback bind when writes are requested.
- Creating or updating a playbook, cancelling a run, accepting or dismissing a
  suggestion, and every TheHive or Cortex write require `confirm: true`.
  Cortex launches also require an allowlisted analyzer on a hash observable.

## Why not Shuffle SOAR, TheHive case templates, or Markdown runbooks?

| Approach | Visual flowchart editor | Step-by-step audit trail | LLM / MCP execution |
| --- | --- | --- | --- |
| **hotwash** | Yes (React flowchart builder) | Yes (tracked run engine with evidence per step) | Native `hotwash-mcp` package |
| Shuffle SOAR | Visual automation workflow | Execution logs | Heavy multi-container SOAR |
| TheHive templates | Linear task checklists | Case task log | No flowchart branching |
| Wiki / Markdown runbooks | Static text | Copy-paste manual notes | No structured state |

Use Shuffle when you want headless API-to-API SOAR webhooks at scale. Use `hotwash` when you want human-readable incident-response runbooks modeled as visual flowcharts that an analyst or an MCP-connected LLM can step through with a full audit trail.

## FAQ

**Can Claude, Cursor, or Codex drive a `hotwash` runbook?**
Yes. Connect the bundled `hotwash-mcp` server so an AI client can inspect active runs, advance steps, and log evidence.

**Does `hotwash` integrate with Wazuh alerts?**
Yes. It supports ingesting Wazuh alerts to kick off matching incident-response playbooks.

**Is `hotwash` self-hosted?**
Yes. FastAPI backend + React frontend running locally on your own infrastructure under the MIT license.

## Part of Lidless Labs

`hotwash` is maintained by [Lidless Labs](https://lidless.dev) ([GitHub](https://github.com/lidless-labs)). Related SOC and IR tools:

- [wazuh-mcp](https://github.com/lidless-labs/wazuh-mcp) - read-only Wazuh SIEM/XDR alerts, agents, and CVE queries over MCP
- [thehive-mcp](https://github.com/lidless-labs/thehive-mcp) - TheHive 5 case management and alert triage over MCP
- [cortex-mcp](https://github.com/lidless-labs/cortex-mcp) - Cortex observable analysis and confirm-gated responders over MCP
- [soc-stack](https://github.com/lidless-labs/soc-stack) - one-command Proxmox SOC lab with Wazuh, TheHive, Cortex, MISP, Zeek, and Suricata

## Development

```sh
.venv/bin/pip install -r requirements-test.txt
npm --prefix mcp ci
npm --prefix web ci
./scripts/verify
```

[`scripts/verify`](scripts/verify) runs backend pytest and parser checks, MCP
tests, type checking and build, then web tests and build. It excludes live
service tests by default. [GitHub Actions](.github/workflows/ci.yml) uses the
same entry point and filters out README-only changes.

[`make install`](Makefile) installs backend test and web dependencies.
`make dev-api` and `make dev-web` start the two services in separate terminals.
`make build` builds the web bundle in `web/dist/`, and `make test` runs the
full gate. Set `git config core.hooksPath hooks` to use the repository's
[pre-push content check](hooks/pre-push).

[Contributing](CONTRIBUTING.md) · [License](LICENSE)
