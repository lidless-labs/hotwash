<p align="center">
  <a href="https://lidless.dev"><img src="docs/assets/marks/hotwash-circle.png" width="48" alt="Lidless Labs"></a>
</p>
<h1 align="center">⚒️ Hotwash</h1>

<p align="center">
  <strong>Interactive incident-response runbooks: build IR playbooks as visual flowcharts, execute them step-by-step, and drive whole runs from an LLM over MCP.</strong>
</p>

<p align="center">
  <a href="https://lidless.dev/hotwash"><strong>Website</strong></a>
  &nbsp;·&nbsp;
  <a href="https://www.npmjs.com/package/hotwash-mcp">hotwash-mcp on npm</a>
  &nbsp;·&nbsp;
  <a href="docs/WAZUH-INGEST.md">Wazuh ingest</a>
  &nbsp;·&nbsp;
  <a href="docs/ROADMAP.md">Roadmap</a>
</p>

<p align="center">
  <img src="https://shieldcn.dev/github/ci/lidless-labs/hotwash.svg?branch=main&workflow=ci.yml" alt="CI status">
  <img src="https://shieldcn.dev/npm/hotwash-mcp.svg" alt="hotwash-mcp on npm">
  <img src="https://shieldcn.dev/badge/React-18.2-61DAFB.svg?logo=react&logoColor=0f172a" alt="React 18.2">
  <img src="https://shieldcn.dev/badge/FastAPI-0.136-009688.svg?logo=fastapi&logoColor=white" alt="FastAPI 0.136">
  <img src="https://shieldcn.dev/badge/license-MIT-green.svg" alt="MIT license">
</p>

Hotwash turns a Markdown or Mermaid playbook into a flowchart. During an incident, analysts can record decisions and attach evidence to individual steps. An MCP client can inspect the same run and, when writes are enabled, advance it.

![Deployed Hotwash Overview showing five playbooks, their node counts, and category coverage](docs/screenshots/workspace-overview.png)

The deployed workspace opens on the playbook inventory. Select a playbook and open its Flowchart tab to follow the procedure.

<details>
<summary>View the Wazuh vulnerability export playbook</summary>

![Flowchart tab showing the opening phases of the Wazuh before-and-after vulnerability export playbook](docs/screenshots/wazuh-playbook-flowchart.png)

</details>

---

## What it does

Hotwash is an incident-response (IR) runbook tool for SOC and blue-team work. It does three things that usually live in three different tools:

- **Authoring.** Parse structured Markdown or Mermaid playbooks into a node-edge graph and render them on an interactive React Flow canvas (phases, steps, decisions, execute nodes, merges). Browse, categorize, and filter a playbook library by type (Incident Response, Vulnerability, Threat Hunting).
- **Execution.** Start a run from a playbook, then walk it step-by-step with live status, timestamps, assignees, notes, decisions, and attached evidence. Every run is queryable state, not a checklist someone re-types into a ticket.
- **Automation.** The `hotwash-mcp` MCP server lets an AI agent drive runs end to end, and the Wazuh ingest path turns alerts into either an auto-started run or a human-review suggestion via HMAC-authenticated mappings.

Keywords: incident response, IR runbooks, SOC, SOAR, playbook automation, Model Context Protocol (MCP), Wazuh alert ingestion, blue team.

---

## Quick Start

```bash
# Clone and install
git clone https://github.com/lidless-labs/hotwash.git
cd hotwash

# Frontend (web app)
cd web && npm install && npm run dev

# Backend (run engine + REST API + MCP backend, from the repo root)
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn api.main:app --port 8000
```

Frontend: **http://localhost:5177**
Backend: **http://localhost:8000**

The web app works offline for visualization without the backend. The backend is required for the execution engine, the REST API, the MCP server, and Wazuh ingest.

---

## MCP server: drive runs from an LLM

`hotwash-mcp` ([on npm](https://www.npmjs.com/package/hotwash-mcp)) is a stdio MCP server that wraps the Hotwash REST API. The setup below starts the published npm package. The transport and tool descriptions below refer to the repository build, which also supports authenticated Streamable HTTP.

Add it to your MCP client config:

```json
{
  "mcpServers": {
    "hotwash": {
      "command": "npx",
      "args": ["-y", "hotwash-mcp"],
      "env": {
        "HOTWASH_URL": "http://localhost:8000",
        "HOTWASH_API_KEY": "your-hotwash-api-key"
      }
    }
  }
}
```

Environment variables read by the server: `HOTWASH_URL` (default `http://localhost:8000`), `HOTWASH_API_KEY` (optional, sent as the API key when the backend requires auth), `HOTWASH_TIMEOUT` (request timeout in seconds, default `30`), `HOTWASH_MCP_ALLOW_MUTATIONS` (set to `true` to enable the state-changing tools, which also requires the loopback HTTP listener: `127.0.0.1` or `::1` with `HOTWASH_MCP_HTTP_TOKEN`; stdio and non-loopback binds stay read-only and do not list them), and `HOTWASH_MCP_ANALYZER_ALLOWLIST` (analyzer IDs `hotwash_run_analyzer` may launch, default `CIRCLHashlookup_1_1,MISP_2_1`).

`HOTWASH_MCP_MAX_EXPORT_BYTES` bounds evidence-record exports (default 262144 bytes,
256 KiB), additionally capped by `HOTWASH_MCP_MAX_RESPONSE_BYTES` (default 5 MiB).
Oversized documents are refused explicitly; no partial JSON is returned.

### Tools

The server registers 13 read-only tools by default and 25 tools when mutations
are enabled on loopback HTTP. All are prefixed `hotwash_` (the remaining
investigation read tools are listed in [`mcp/README.md`](mcp/README.md)):

| Tool | What it does |
|------|--------------|
| `hotwash_list_playbooks` | List playbooks in the library with optional category/tag/search filters; returns id, title, category, tags, and node count. |
| `hotwash_get_playbook` | Fetch the full graph (nodes + edges) and metadata for one playbook by id. |
| `hotwash_create_playbook` | Create a draft playbook from Markdown; always adds the `soc-bot` and `draft` tags. Requires `confirm: true`. |
| `hotwash_update_playbook` | Update supplied fields of a playbook already tagged `soc-bot`, preconditioned on the `updated_at` it read. Requires `confirm: true`. |
| `hotwash_get_run_report` | Read a known run report as Markdown (default) or selected structured JSON (`format: "json"`). |
| `hotwash_export_run` | Export a complete evidence-record JSON document; refuses oversized documents with a REST route for the full export. |
| `hotwash_list_runs` | Read existing runs newest first by start time, filtered by optional status and playbook id; limit 1 to 200, default 50. Returns incident and playbook titles and ids, status, step counts, and start/completion timestamps. |
| `hotwash_start_run` | Start a new execution of a playbook against an incident; clones nodes into per-step state and returns the execution id. |
| `hotwash_query_run` | Get current execution state: status, the full step list with statuses/evidence/notes, and optionally the timeline. |
| `hotwash_advance_step` | Update a single step: change status, assign an analyst, append a note, or record a decision. |
| `hotwash_cancel_run` | Abandon an in-progress run (stays queryable for the audit log). Destructive; requires `confirm: true`. |
| `hotwash_attach_artifact` | Attach a text or base64 binary artifact (log snippet, screenshot, hash list) to a step. |
| `hotwash_list_suggestions` | List ingest suggestions queued from `mode=suggest` Wazuh mappings (the analyst review queue). |
| `hotwash_accept_suggestion` | Promote a pending suggestion into a real execution, carrying its Wazuh alert as context. Destructive; requires `confirm: true`. |
| `hotwash_dismiss_suggestion` | Dismiss a pending suggestion as noise and anchor the mapping cooldown. Destructive; requires `confirm: true`. |
| `hotwash_create_case` | Create a TheHive triage case (severity at most 2, TLP/PAP at most AMBER, `soc-bot` tag always added). Requires `confirm: true`. |
| `hotwash_add_case_observable` | Add a complete md5/sha1/sha256 hash or a file path to a case. Requires `confirm: true`. |
| `hotwash_add_case_comment` | Append an internal comment (at most 8000 characters) to a case. Requires `confirm: true`. |
| `hotwash_run_analyzer` | Launch an allowlisted Cortex analyzer (default `CIRCLHashlookup_1_1`, `MISP_2_1`) on a hash observable. Requires `confirm: true`. |

State-changing tools (`hotwash_start_run`, `hotwash_advance_step`, `hotwash_attach_artifact`, `hotwash_cancel_run`, `hotwash_accept_suggestion`, `hotwash_dismiss_suggestion`, `hotwash_create_playbook`, `hotwash_update_playbook`, `hotwash_create_case`, `hotwash_add_case_observable`, `hotwash_add_case_comment`, `hotwash_run_analyzer`) run only when the operator sets `HOTWASH_MCP_ALLOW_MUTATIONS=true` **and** the server is the loopback HTTP listener (`127.0.0.1` or `::1`) started with `HOTWASH_MCP_HTTP_TOKEN`; the stdio transport and any non-loopback bind stay read-only and do not register or list them. Destructive tools (`hotwash_cancel_run`, `hotwash_accept_suggestion`, `hotwash_dismiss_suggestion`) and the four TheHive write tools additionally refuse to act unless the caller passes `confirm: true`, and the API enforces the same confirmation, so a direct HTTP call cannot skip it. Results are typed, size-bounded, and mark upstream-written fields as untrusted.

---

## Features

- **Markdown to Flowchart** - Parse structured Markdown playbooks into node-edge graphs
- **Mermaid Syntax** - Native support for Mermaid flowchart syntax
- **Interactive Canvas** - Drag, pan, zoom with React Flow
- **Custom Node Types** - Phase, Step, Decision, Execute, Merge with 5 variant styles
- **Playbook Library** - Browse, categorize, and filter by type (Vulnerability, Incident Response, Threat Hunting)
- **Execution Engine** - Run playbooks step-by-step with live status tracking, timestamps, and execution history
- **AI Playbook Generation** - Generate complete playbooks from natural language incident descriptions
- **SOAR Integration** - Built-in action library with connections to real response platforms
- **MCP Integration** - Model Context Protocol server so AI agents can drive runs
- **Wazuh Ingest** - HMAC-authenticated alert ingestion with mapping rules and a suggestion queue
- **MiniMap & Controls** - Bird's-eye view and viewport navigation
- **Client-Side Parsing** - Zero-latency Markdown rendering in browser
- **5 Visual Themes** - SOC, Analyst, Terminal, Command, Cyber variants
- **Guided Tour** - Interactive walkthrough for first-time users
- **Offline-First** - No backend required for visualization

---

## Tech Stack

| Layer | Technology | Purpose |
|-------|-----------|---------|
| **Frontend** | React 18.2 | Interactive dashboards |
| **Language** | TypeScript 5.3 | Type safety |
| **Styling** | Tailwind CSS 3.4 | Utility-first CSS |
| **Canvas** | React Flow Renderer 10.3 | Node-edge graph visualization |
| **State** | Zustand | Global state management |
| **Bundler** | Vite 5 | Dev server and build |
| **Backend** | FastAPI 0.136 | Playbook storage, execution engine, integrations |
| **MCP** | @modelcontextprotocol/sdk 1.29 | `hotwash-mcp` server (Node >= 20) |
| **Parser** | Custom Markdown Parser | Inline playbook parsing |

---

## Playbook Syntax

### Markdown Format

```markdown
# Incident Response: Ransomware Attack

## Phase: Detection
- Step: Identify affected systems
  - Check EDR alerts
  - Correlate with SIEM events
  - Document initial indicators

## Phase: Analysis
- Decision: Is it a critical system?
  - YES -> Execute: Isolate from network
  - NO -> Execute: Begin forensic collection

## Phase: Containment
- Step: Isolate affected hosts
  - Segment network access
  - Disable user accounts
  - Preserve evidence

## Phase: Eradication
- Step: Remove malware
  - Scan with multiple AV engines
  - Remove registry keys
  - Patch vulnerabilities

## Phase: Recovery
- Step: Restore systems
  - Restore from clean backups
  - Apply security patches
  - Re-enable user access
```

### Mermaid Format

```mermaid
flowchart TD
    A[Detection] --> B{Critical System?}
    B -->|Yes| C[Isolate Network]
    B -->|No| D[Preserve Evidence]
    C --> E[Begin Analysis]
    D --> E
    E --> F[Eradicate Threat]
    F --> G[Recover Systems]
```

---

## Node Types

| Type | Purpose | Example |
|------|---------|---------|
| **Phase** | Major incident response phase | Detection, Analysis, Containment |
| **Step** | Procedural action | Execute EDR scan, Document findings |
| **Decision** | Conditional branch (Yes/No) | Is it critical? Is malware present? |
| **Execute** | SOAR action or tool integration | Isolate host, Disable account, Block IP |
| **Merge** | Convergence point | Rejoining analysis paths |

---

## 5 Variants

| Variant | Theme | Use Case |
|---------|-------|----------|
| **SOC** | Dark slate, red accents | Security operations center |
| **Analyst** | Clean white, blue | Professional analysis |
| **Terminal** | Black, matrix green | Technical incident response |
| **Command** | OD green, amber | Military-style operations |
| **Cyber** | Neon cyan/magenta | Cyberpunk aesthetic |

All variants use the same parsing engine and React Flow canvas. Switch themes instantly.

---

## Project Structure

```text
hotwash/
├── web/                      # React 18 + TypeScript + Vite frontend
│   ├── src/
│   │   ├── components/       # FlowCanvas (React Flow), panels, viewers
│   │   ├── pages/            # Editor, Library, Executions, Suggestions, ...
│   │   ├── parsers/          # Client-side Markdown/Mermaid parsing
│   │   ├── api/              # Backend API client
│   │   ├── hooks/            # useExecutionSocket and friends
│   │   └── variants/         # Theme layouts
│   ├── package.json
│   └── vite.config.ts
├── api/                      # FastAPI backend (run engine + REST API)
│   ├── main.py               # Entry point
│   ├── routers/              # playbooks, executions, export, ingest, integrations, parse
│   ├── services/             # Execution engine, ingest matching, tags
│   ├── parsers/              # Markdown + Mermaid parsers
│   ├── integrations/         # SOAR integration clients (TheHive)
│   └── tests/                # pytest suite
├── mcp/                      # hotwash-mcp npm package (MCP server, Node >= 20)
│   ├── src/index.ts          # Entry point
│   └── src/tools/            # playbooks, runs, suggestions, artifacts tools
├── docs/                     # ARCHITECTURE, CONFIGURATION, THEHIVE-INTEGRATION, WAZUH-INGEST
└── requirements.txt
```

---

## SOAR Actions

Built-in action library for common SOAR platforms:

**Incident Response Actions:**
- `isolate_host` - Remove host from network
- `disable_account` - Disable user account
- `block_ioc` - Block IP/domain/hash
- `snapshot_vm` - Create VM snapshot
- `quarantine_email` - Isolate email message

**Reconnaissance:**
- `whois_lookup` - IP/domain registration info
- `virustotal_check` - File hash reputation
- `shodan_search` - Internet scan results

All actions are templates that teams can customize.

---

## How an agent works with Wazuh and TheHive

### From a Wazuh alert to a run

The Wazuh forwarder sends the alert body, mapping ID, and HMAC signature to Hotwash. For an authenticated alert, the mapping determines whether an analyst gets a review item or a run starts immediately.

```mermaid
flowchart TD
    W[Wazuh forwarder] -->|Signed alert| H[Hotwash ingest API]
    H --> M{Mapping outcome}
    M -->|Auto| R[Playbook run]
    M -->|Suggest| Q[Pending suggestion]
    M -->|Off, mismatch, or cooldown| L[Log outcome]
    A[Agent via hotwash-mcp] -->|List suggestions| Q
    Q -->|Accept| R
    Q -->|Dismiss| D[Dismissed suggestion]
    A -->|Query steps and evidence| R
```

An analyst can review a suggestion in the web app. An agent can accept or dismiss one through the write-enabled MCP listener with `confirm: true`. An accepted suggestion carries the alert into the run. [Wazuh mapping and cooldown reference](docs/WAZUH-INGEST.md)

### From an agent investigation to a TheHive case

For a Wazuh SHA-256 finding, the agent can call `hotwash_check_finding` to look for candidates in TheHive cases and local runs. A candidate still needs analyst verification. The agent can inspect case observables before recording a finding. Creating a Hotwash run and creating a TheHive case are separate actions.

```mermaid
sequenceDiagram
    participant A as Agent
    participant M as hotwash-mcp
    participant H as Hotwash API
    participant T as TheHive
    A->>M: List cases or read observables
    M->>H: Request case evidence
    H->>T: Query configured integration
    T-->>H: Case records
    H-->>M: Results
    M-->>A: Bounded evidence
    opt Writes enabled on authenticated loopback HTTP
        A->>M: Create case with confirmation
        M->>H: Submit bounded case fields
        H->>T: Create triage case
        T-->>H: Case ID
        H-->>M: Created case
        M-->>A: Case ID for later calls
    end
```

New agent-created cases carry the `soc-bot` tag. The agent can use the case ID in a separately confirmed call to add a hash, file path, or internal comment. The diagram describes the repository build. For the HTTP listener and tool list, see the [MCP setup guide](mcp/README.md#http-mode) and [TheHive connector guide](docs/THEHIVE-INTEGRATION.md).

---

## Roadmap

The proposed next release starts with a Wazuh mapping preview. An analyst could try a sample alert and see whether the rule would start a run, queue a suggestion, or suppress it. See the [roadmap and versioning plan](docs/ROADMAP.md#proposed-next-release) for acceptance criteria and release checks.

---

## Why not just a Markdown doc or a flowchart tool?

- **vs. a playbook in a wiki or Markdown file:** a doc is read-only prose. Hotwash runs the playbook: live step status, timestamps, assignees, decisions, and attached evidence become queryable state and an audit trail, not a checklist someone re-types into a ticket.
- **vs. a diagram tool (Mermaid Live, draw.io, Lucidchart):** those draw the flowchart and stop there. Hotwash parses the same Markdown/Mermaid into a graph *and* executes it, with an engine, a run history, and an MCP surface an agent can drive.
- **vs. a full commercial SOAR platform:** Hotwash is a local-first, MIT-licensed, self-hosted runbook engine you can read and extend. SOAR actions ship as customizable templates; the design is human-and-agent in the loop, not a black box that fires playbooks autonomously.

## What Hotwash is not

- Not a SIEM and not a detection engine. It ingests Wazuh alerts; it does not generate them.
- Not a turnkey SOAR with vendor integrations for every tool. SOAR actions (`isolate_host`, `block_ioc`, and friends) are templates teams customize; the backend includes connectors for TheHive, Wazuh, and HTTP webhooks.
- Not a hosted or multi-tenant service. It is a self-hosted app you run yourself.
- Not a fully autonomous responder. Destructive MCP tools require explicit confirmation, and `mode=suggest` Wazuh mappings route to a human-review queue by design.
- Not finished. It is WIP; expect the surface to change.

---

## Contributing & security

- [CONTRIBUTING.md](CONTRIBUTING.md) - how to set up, what lands easily, and what needs an issue first.
- [SECURITY.md](SECURITY.md) - how to report a vulnerability (please do not open a public issue).
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) - Contributor Covenant 2.1.
- [CHANGELOG.md](CHANGELOG.md) - notable changes.

---

## License

MIT - see [LICENSE](LICENSE) for details.

---

<p align="center"><a href="https://lidless.dev">Part of <strong>Lidless Labs</strong></a> &middot; the eye does not close</p>

<p align="center"><sub><strong>Security / SOC:</strong> <a href="https://github.com/lidless-labs/soc-stack">soc-stack</a> &middot; <a href="https://github.com/lidless-labs/wazuh-mcp">wazuh-mcp</a> &middot; <a href="https://github.com/lidless-labs/misp-mcp">misp-mcp</a> &middot; <a href="https://github.com/lidless-labs/suricata-mcp">suricata-mcp</a> &middot; <a href="https://github.com/lidless-labs/thehive-mcp">thehive-mcp</a> &middot; <a href="https://github.com/lidless-labs/cortex-mcp">cortex-mcp</a> &middot; <a href="https://github.com/lidless-labs/mitre-mcp">mitre-mcp</a> &middot; <a href="https://github.com/lidless-labs/zeek-mcp">zeek-mcp</a></sub></p>

<p align="center"><sub><a href="https://lidless.dev">All tools</a> &middot; <a href="https://github.com/lidless-labs">Lidless Labs on GitHub</a></sub></p>
