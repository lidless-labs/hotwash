# Roadmap

## Proposed next release

1. **Preview a Wazuh mapping with a sample alert (medium effort).** Give the mapping owner the matched criteria, cooldown result, and expected outcome before enabling a rule. Reuse the checks in [the ingest service](../api/services/ingest.py). In the acceptance test, previewing the same fixture twice produces the same result and leaves run, suggestion, and suppression records untouched.
2. **Show ATT&CK techniques in the run report (medium effort).** Analysts can already review suggested techniques in the [mapping panel](../web/src/components/ATTACKMappingPanel.tsx). Save confirmed mappings with the run and include the technique IDs beside the corresponding steps in the [report](../web/src/pages/ReportPage.tsx). Start with one annotated playbook and one older run with no mappings. Older runs should show only techniques recorded at execution time.

### Release sequence

- Compare the deployed workspace with a clean build of the release candidate. The deployment pictured in the README opens on Overview and offers Content, Flowchart, and Source tabs. Bring that interface into the release candidate and verify both pictured routes before tagging.

- Target **Hotwash v0.3.0** after the selected work merges. The last repository release tag is v0.2.2. The changes since then include new investigation tools, reports, and evidence exports. Review the final diff against v0.2.2 and move the shipped entries from Unreleased into a dated changelog section. Include the migration for clients that list more than 200 playbooks. REST clients page through `GET /api/playbooks` with `limit` and `offset` and read the matching count from the `X-Total-Count` response header. For MCP clients, `hotwash_list_playbooks` returns the matching count in `total`. Pass `next_offset` as the next call’s `offset` until `next_offset` is null.
- Treat **hotwash-mcp** as a separate version line. The package and MCP handshake already declare 0.4.0. Compare the final tool list and compatibility changes with the published package, check the lockfile and handshake version, and choose the package version before tagging.
- Run `./scripts/verify` on the release candidate with CI's pinned test dependencies. Inspect the README screenshots and both Mermaid maps in the rendered PR. Verify the package contents with `npm pack --dry-run` from `mcp/` after the build.
- Obtain release approval before pushing a tag. The [CI workflow](../.github/workflows/ci.yml) can publish a new npm package version on **either** a repository `v*` tag or an `mcp-v*` tag. Decide whether the package should ship with this release before creating either tag. After publication, compare the tag SHA with the verified commit and check the installed package version and tool list.

## Pillar 1: hotwash-mcp (SHIPPED)

Status: SHIPPED. Lives at `mcp/` in this repo and ships as `hotwash-mcp`
on npm with playbook, run, suggestion, and artifact tools all live.

A Model Context Protocol server that exposes the playbook engine to MCP
clients (Claude Code, OpenClaw, Codex CLI, Cursor, Hermes, etc.).

### Tools exposed

| Tool | Purpose |
|------|---------|
| `list_playbooks` | Browse the library, filter by tag/category |
| `get_playbook` | Fetch full graph (nodes, edges, metadata) |
| `start_run` | Begin an execution with optional context (alert payload, IOC, ticket id) |
| `advance_step` | Mark a step done, attach evidence, branch on a decision |
| `attach_artifact` | Upload a file or text blob to the current step |
| `query_run` | Get current run state (active step, history, decisions taken) |
| `cancel_run` | Abandon a run with a reason |

The repository build supports stdio and authenticated Streamable HTTP. It exposes write tools only on the loopback HTTP listener when the operator enables mutations. See the [MCP guide](../mcp/README.md) for the full tool list and client settings.

## Pillar 2: Wazuh alert ingestion (SHIPPED)

Status: SHIPPED in PR [#9](https://github.com/solomonneas/hotwash/pull/9)
(commits [`5d1dd32`](https://github.com/solomonneas/hotwash/commit/5d1dd32)
initial implementation,
[`9447cac`](https://github.com/solomonneas/hotwash/commit/9447cac) review fixes).

See [WAZUH-INGEST.md](./WAZUH-INGEST.md) for the full reference: integration
script template, mapping CRUD examples, HMAC scheme, cooldown semantics.

### What landed

- `POST /api/ingest/wazuh` webhook with HMAC-SHA256 auth and a per-mapping
  shared secret, plus a 256 KB body cap (413 over).
- `WazuhMapping` table with three modes (`auto`, `suggest`, `off`),
  CSV-of-exacts patterns on `rule.id` / `rule.groups` / `agent.name`, and a
  per-mapping cooldown window.
- CRUD endpoints under `/api/ingest/mappings` (X-API-Key gated): list, create,
  get, patch, delete. PATCH covers cooldown and secret rotation.
- Seed mapping for Wazuh rule 23505 (vulnerability-detector level 10) wired to
  the seeded Wazuh CVE playbook in `suggest` mode.
- Body size cap enforced before and after read so a misbehaving integration
  cannot OOM the API or bloat the database.
- `IngestSuppressionLog` doubles as the cooldown anchor: only
  `dispatched_auto`, `dispatched_suggest`, and `cooldown` rows count toward
  the next cooldown window. `no_match` and `mode_off` do not, so flipping a
  mapping does not silently swallow the next legitimate alert.

## Supporting work (lands as the pillars need it)

- **Connector interface.** SHIPPED. SOAR Execute nodes can call registered backend connectors through `/api/integrations/{tool}/actions/{action}`. The contract is proven with TheHive plus `http_webhook`, and action results can attach to run steps as replayable evidence.
- **CLI.** `hotwash run <playbook>` driven by the same engine as the UI. Useful as a Wazuh action target and as a fallback when the web UI is not available.
- **ATT&CK mapping.** The `ATTACKMappingPanel.tsx` exists; finish wiring techniques to nodes and surface them in run reports.
- **Storage migration tooling.** Already in place for the rebrand; reusable when the playbook schema next changes.

## Beyond

These are not scheduled, just parking-lot ideas worth keeping visible.

- Real-time multi-user runs (websocket transport, audit log)
- Connector marketplace (plug-in npm packages, similar shape to MCP servers)
- STIX / MISP / IACD export formats so playbooks travel between tools
- Dry-run mode: replay a synthetic alert through a playbook end-to-end without side effects
- Metrics dashboard (MTTD, MTTR, step duration distributions per playbook)
- Playbook versioning with git-style diffs
- Import recipes for NIST SP 800-61, CISA, and MITRE D3FEND library content

## Status legend

When work starts on an item, link the PR or issue inline next to the bullet.
The roadmap is the source of truth for "what's next" and a hint, not a
contract; pull requests that ignore the order but improve the product are
welcome.
