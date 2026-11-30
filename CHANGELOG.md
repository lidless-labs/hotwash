# Changelog

All notable changes to Hotwash. The `hotwash-mcp` npm package keeps its own
version line (`mcp-v*` tags); entries here cover the whole repo.

## [Unreleased]

### Added
- MCP `hotwash_export_run` returns complete evidence-record exports with a
  configurable 256 KiB default byte ceiling and explicit refusal with a REST
  route for oversized documents. `hotwash_get_run_report` supports Markdown
  (the default) and selected structured JSON. Both reads retain backend error
  status without exposing error details.


### Changed
- The README now shows the deployed workspace overview and Wazuh playbook flowchart, with diagrams for Wazuh alert triage and TheHive case investigation.
- `hotwash_list_runs` accepts limits from 1 to 200 (default 50), sends the
  exact requested limit to the existing executions API, and preserves its
  newest-first order. Full inventories report `inventory_limit_reached`
  instead of fetching a sentinel. Public-entry tests cover stdio and
  Streamable HTTP with a local backend fixture.
- `GET /api/playbooks` defaults to 200 results and accepts limits up to 500.
  The default cap is a breaking change for clients that previously expected
  an unbounded list; use `X-Total-Count` with `limit` and `offset` to retrieve
  the full library. The response body remains an array.
- Wazuh `run_active_response` is closed by default: it needs a nonempty
  `HOTWASH_WAZUH_AR_COMMANDS` allow-list (`403` otherwise), `"confirm": true`
  on every request, and supports `"dry_run": true`.
- The API enforces confirmation itself: accepting or dismissing a suggestion
  and deleting an execution need `confirm=true`, and abandoning an execution
  needs `"confirm": true` in the body. The web UI and MCP server send it.
- `HOTWASH_READ_ONLY_API_KEY` adds a read-scope key and `HOTWASH_READ_ONLY=true`
  limits every key to read scope. Scope is enforced for all key-gated routes.
- Live execution sockets authenticate with a short-lived ticket from
  `POST /api/executions/:id/live-ticket`. The `api_key` query parameter is no
  longer accepted (the `X-API-Key` header still works for non-browser clients).
- The web UI no longer reads `VITE_HOTWASH_API_KEY` in production builds. The
  key is entered in the settings panel and kept for the browser session.
- Upstream responses from TheHive, Wazuh, and webhook targets are read through
  a byte limit (`HOTWASH_MAX_UPSTREAM_BYTES`, default 5 MiB).
- `hotwash-mcp`: state-changing tools require `HOTWASH_MCP_ALLOW_MUTATIONS=true`
  (read-only by default); results include `structuredContent`, are bounded, and
  label upstream-written fields as untrusted; tools declare all four annotation
  hints; the backend client follows redirects only within its own origin and
  reads responses through a byte limit (`HOTWASH_MCP_MAX_RESPONSE_BYTES`).
  `hotwash_list_playbooks` returns an object instead of a bare array; it is
  paginated (`limit` up to 200, `offset`) and reports `total`, `returned`,
  `truncated` and `next_offset`. `hotwash_list_suggestions` caps `limit` at 200.
- `hotwash-mcp`: state-changing tools need `HOTWASH_MCP_ALLOW_MUTATIONS=true`
  **and** the loopback HTTP listener (`127.0.0.1` or `::1`) with its dedicated
  `HOTWASH_MCP_HTTP_TOKEN`. The stdio transport stays read-only, and a read-only
  server does not register or list the state-changing tools at all. The HTTP
  server decides from the address the kernel reports after binding, so
  `HOTWASH_MCP_HTTP_HOST=localhost` works when it resolves to loopback, while an
  IPv4-mapped `::ffff:127.0.0.1` bind is refused.
- `PUT /api/playbooks/{id}` takes an optional `expected_updated_at`
  precondition and returns `409` when the playbook changed since it was read.
  The precondition check and the `updated_at` bump are one conditional UPDATE,
  and every accepted write (including a tags-only change, which SQLAlchemy's
  `onupdate` missed) sets `updated_at` in Python to a microsecond timestamp.
  An edit in the same second as the read is therefore still detected, and the
  `updated_at` a read returns round-trips exactly into the precondition.
  `Playbook.updated_at` no longer carries a column `onupdate` at all, so no
  write path can fall back to SQLite's whole-second `CURRENT_TIMESTAMP`: create,
  update, duplicate, import, soft delete, share, and revoke each assign a
  microsecond value strictly greater than the stored one, and a share or revoke
  in the same second as an edit can no longer move `updated_at` backward past
  it. `hotwash_update_playbook` sends the `updated_at` from its ownership read
  and reports a conflict instead of overwriting a retagged playbook. Callers
  that omit the field (the web UI) still get `updated_at` bumped.
- `PlaybookCreate`, `PlaybookUpdate`, and `PlaybookImport` reject unknown fields
  and apply the same bounds as the MCP playbook tools: title 200, description
  8000, category 100, content 100000, and up to 18 tags of 1 to 100 characters
  (the `Tag.name` column length). Blank and whitespace-only titles, content,
  categories and tags are refused, so a `" "` tag can no longer clear a
  playbook's tags. Both import routes apply the same bounds, and a duplicate's
  ` (Copy)` suffix is truncated so the title stays within 200 characters.
  `hotwash_update_playbook` refuses a merged tag list over 18 before sending it.
- `POST /api/playbooks/import` accepts `content_markdown: null` when the export
  carries a usable `graph_json` (at least one node), so a graph-only playbook
  saved from the canvas round-trips instead of being rejected. Import never
  truncates a historical value: a title, description, category, tag name, tag
  count, or Markdown body above the current bound is rejected with a `422` that
  names the field and the limit. The `PlaybookCreate` and `PlaybookUpdate`
  bounds are unchanged.

### Added
- MCP `hotwash_create_playbook` and `hotwash_update_playbook`: bounded Markdown
  authoring with operator mutation gating, literal confirmation, strict fields,
  mandatory `soc-bot`/`draft` tags on create, and updates limited to targets
  already tagged `soc-bot`.
- TheHive `add_comment` SOAR action: appends an internal comment (1 to 8000
  characters) to a case through
  `POST /integrations/thehive/actions/add_comment`, with strict id and message
  validation, a client method, connector dispatch, mock response, and docs. It
  refuses mock mode like the other write actions.
- `hotwash-mcp` 0.4.0: four bounded TheHive write tools for SOC triage,
  `hotwash_create_case`, `hotwash_add_case_observable`,
  `hotwash_add_case_comment` and `hotwash_run_analyzer`. Each needs
  `HOTWASH_MCP_ALLOW_MUTATIONS=true` and `confirm: true`. Cases are capped at
  severity 2 and TLP/PAP AMBER and always carry the `soc-bot` tag. Observables
  are limited to complete md5/sha1/sha256 hashes and file paths. Analyzer
  launches are limited to an operator allowlist of analyzer names mapped to
  Cortex worker IDs (`HOTWASH_MCP_ANALYZER_ALLOWLIST`, `Name=WorkerId` pairs,
  empty by default) and to hash observables proven to belong to the case. There are
  no update, delete, merge, close or share tools.
- TheHive `run_analyzer` SOAR action: launches a Cortex analyzer on an
  observable through TheHive's Cortex link
  (`POST /integrations/thehive/actions/run_analyzer`), with strict id
  validation, a client method, connector dispatch, mock response, and docs.
  It launches only; no job polling or analyzer listing.
- "Suspicious Binary Triage" seed playbook: Wazuh rootcheck hit to evidence
  collection, TheHive case, Cortex hash analyzers, a manual package-verify
  evidence step, and SOC-owner-gated false-positive and close-out decisions.
  The approval gate is advisory in Hotwash until owner-identity approval
  exists: Hotwash does not authenticate approvers and callers share one API key.
- Maintainer-health docs: `SECURITY.md`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md`, GitHub issue templates (bug + feature), an issue
  config that disables blank issues and links the website and security
  policy, and a pull-request template with a no-PII / content-guard check.
- README rewritten lead-first around the incident-response + MCP
  differentiator, with a website link, a copyable MCP client config block,
  and the full verified `hotwash_*` tool list.
- Tag-triggered npm publish job for `hotwash-mcp` (tags `mcp-v*` / `v*`)
  with a skip-if-already-published guard and npm provenance.
- `HOTWASH_CORS_ORIGINS` env var: CORS origins are now configurable, with
  localhost-only defaults and narrowed methods/headers.
- TheHive integration: live `create_case`, `create_alert`, and
  `add_observable` SOAR actions with a structured client, Pydantic request
  schemas, and an opt-in live smoke test (`-m live`).
- Connector interface for live SOAR actions: registered connectors expose
  action schemas and dispatch through generic integration endpoints, with
  TheHive behind the contract, a new `http_webhook.post_json` connector, and
  optional action-result evidence attached to run steps.
- Wazuh connector: authenticated manager API client, agent query actions,
  active-response trigger action, mock payloads, and an opt-in live smoke
  test.
- Wazuh ingest hardening: route-aware forwarder template that serves
  multiple mappings from one integration script.
- GitHub Actions CI running the full `scripts/verify` gate.
- Web test suite: vitest coverage for the client-side markdown parser,
  wired into `scripts/verify`.
- `scripts/verify`: single verification entrypoint for all components.

### Changed
- Backend dependencies repinned (FastAPI 0.136, Pydantic 2.13, pytest 9)
  and installed via a repo venv; the verify gate prefers `.venv` python.
- Web bundle split into app + react + react-flow chunks (main chunk
  617 kB -> 321 kB).
- README quickstart, badges, roadmap prose, and Makefile targets brought
  back in line with the actual tree and ports.

### Fixed
- Case-comment queries sort by `_createdAt`, avoiding an unsupported `createdAt`
  sort property while preserving response timestamp evidence.
- First-run playbook seeding no longer depends on a hardcoded OpenClaw
  workspace path; seeds ship under `api/seed_data/playbooks` and
  `HOTWASH_PLAYBOOK_SEED_DIR` overrides the source directory.
- Markdown link hrefs are sanitized before render: playbook content can no
  longer smuggle a `javascript:`/`vbscript:`/`data:` link (stored XSS), and
  inline rendering is length-capped against a quadratic-regex tab freeze.
- Wazuh active-response can be restricted with a `HOTWASH_WAZUH_AR_COMMANDS`
  allow-list, and a partial failure (`failed_items`) is surfaced instead of
  being recorded as a successful action.
- HTTP webhook connector rejects `..`/`%2e` path traversal and fails on a
  stored credential that cannot be decrypted instead of sending unauthenticated.
- A completed/abandoned run's step status and decisions are frozen (409);
  reopening a completed step clears its stale `completed_at` in both the router
  and the replay reducer.
- Mermaid parsing: a shaped re-mention upgrades a node's label/type (a decision
  no longer stays a step), subgraph steps survive round-trip export, and a
  duplicate node id no longer creates an unreachable step that blocks 100%.
- SSRF guard closes the DNS-rebinding TOCTOU: integration fetches now
  resolve once, validate every resolved address, and connect to the
  pinned IP with the original hostname kept for Host/SNI; redirects on
  outbound integration requests are disabled.
- Generated API key and Wazuh seed secret are no longer written to logs
  at debug level; deployment docs now require `HOTWASH_API_KEY`.
- SSRF guard now blocks IPv6 private, loopback, and link-local targets.
- `case_id` values are validated and URL-encoded to block path injection.
- TheHive `status` reads the top-level version field of TheHive 5.4.
- MCP server strips draft-07 `$schema` from `tools/list` for Anthropic
  client compatibility.

### Removed
- Unused `Markdown` pin (clears the PYSEC-2026-89 advisory; nothing
  imports the package).
- Tracked runtime SQLite database (`api/data/playbooks.db`) removed from
  the repo and scrubbed from history; the API seeds itself on startup.
- Stale `web/public/index.html` duplicate.

## v0.2.2 and earlier

Tagged before this changelog existed. See the git history of the tags
`v0.2.0` through `v0.2.2` and `mcp-v0.3.0`.
