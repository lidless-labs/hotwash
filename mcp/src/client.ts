import { DEFAULT_MAX_EXPORT_BYTES, DEFAULT_MAX_RESPONSE_BYTES, type HotwashConfig } from "./config.js";
import type {
  ExecutionDetail,
  ExecutionStep,
  ExecutionSummary,
  PlaybookDetail,
  PlaybookSummary,
  SuggestionAcceptResponse,
  SuggestionDetail,
  SuggestionState,
  SuggestionSummary,
  TimelineEvent,
  ReadMetadata,
  ReadPage,
  CaseEvidence,
  ObservableEvidence,
  CommentEvidence,
  AnalyzerJobEvidence,
  RunReport,
  FindingCheckRequest,
  FindingCheckResponse,
} from "./types.js";

const MAX_REDIRECTS = 3;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const MAX_ERROR_DETAIL_CHARS = 500;

export class ApiStatusError extends Error {
  constructor(readonly status: number) { super(`Hotwash API HTTP ${status}`); }
}

export class ResponseTooLargeError extends Error {
  constructor(limit: number) {
    super(`Hotwash API response exceeded the ${limit} byte limit`);
  }
}

export interface PlaybookListPage {
  playbooks: PlaybookSummary[];
  totalCount: number;
}

// A 409 from a playbook PUT means someone else wrote the playbook between the
// read and the write. The caller re-reads; nothing here echoes backend text.
export class PlaybookConflictError extends Error {
  constructor() {
    super("Hotwash playbook changed since it was read; re-read the playbook before retrying");
  }
}

// Read a response body through a strict byte ceiling so an oversized or
// unending body is cut off before it is buffered whole or parsed.
async function readBodyLimited(response: Response, limit: number): Promise<string> {
  const declared = Number(response.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > limit) {
    await response.body?.cancel().catch(() => undefined);
    throw new ResponseTooLargeError(limit);
  }
  if (!response.body) return "";
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let total = 0;
  let text = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel().catch(() => undefined);
      throw new ResponseTooLargeError(limit);
    }
    text += decoder.decode(value, { stream: true });
  }
  return text + decoder.decode();
}

function describeDetail(detail: unknown): string {
  const text = typeof detail === "string" ? detail : JSON.stringify(detail);
  return text.length > MAX_ERROR_DETAIL_CHARS ? `${text.slice(0, MAX_ERROR_DETAIL_CHARS)}...` : text;
}

export class HotwashClient {
  private readonly baseUrl: string;
  private readonly origin: string;
  private readonly apiKey?: string;
  private readonly timeout: number;
  private readonly maxResponseBytes: number;
  private readonly maxExportBytes: number;

  constructor(config: HotwashConfig) {
    this.baseUrl = config.url;
    this.origin = new URL(config.url).origin;
    this.apiKey = config.apiKey;
    this.timeout = config.timeout;
    this.maxExportBytes = config.maxExportBytes ?? DEFAULT_MAX_EXPORT_BYTES;
    this.maxResponseBytes = config.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  }

  private headers(extra: Record<string, string> = {}): Record<string, string> {
    const base: Record<string, string> = { Accept: "application/json", ...extra };
    if (this.apiKey) base["X-API-Key"] = this.apiKey;
    return base;
  }

  // Redirects are followed by hand, only within the configured origin and for a
  // few hops, so the API key header is only ever sent to the configured backend.
  private async fetchSameOrigin(first: string, init: RequestInit): Promise<Response> {
    let target = first;
    let current = init;
    for (let hop = 0; ; hop += 1) {
      const response = await fetch(target, { ...current, redirect: "manual" });
      if (!REDIRECT_STATUSES.has(response.status)) return response;
      await response.body?.cancel().catch(() => undefined);
      const location = response.headers.get("location");
      if (!location || hop >= MAX_REDIRECTS) {
        throw new Error(`Hotwash API ${response.status}: redirect not followed`);
      }
      const next = new URL(location, target);
      if (next.origin !== this.origin) {
        throw new Error(`Hotwash API ${response.status}: refusing redirect to a different origin`);
      }
      const method = (current.method ?? "GET").toUpperCase();
      if (response.status === 303 || ((response.status === 301 || response.status === 302) && method === "POST")) {
        const { body: _body, ...rest } = current;
        current = { ...rest, method: "GET" };
      }
      target = next.toString();
    }
  }

  private async request<T>(
    path: string,
    init: RequestInit = {},
    parseJson = true,
    limit = this.maxResponseBytes,
    statusOnly = false,
    onResponse?: (response: Response) => void,
  ): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeout);
    try {
      const response = await this.fetchSameOrigin(`${this.baseUrl}${path}`, {
        ...init,
        headers: { ...this.headers(init.body && !(init.body instanceof FormData) ? { "Content-Type": "application/json" } : {}), ...(init.headers as Record<string, string> | undefined) },
        signal: controller.signal,
      });
      onResponse?.(response);
      if (!response.ok && statusOnly) {
        await response.body?.cancel().catch(() => undefined);
        throw new ApiStatusError(response.status);
      }
      const text = await readBodyLimited(response, limit);
      if (!response.ok) {
        let detail: unknown = response.statusText || `HTTP ${response.status}`;
        try {
          const data = text ? JSON.parse(text) : null;
          if (data?.detail) detail = data.detail;
          else if (data?.error) detail = data.error;
        } catch {
          // body wasn't JSON; keep statusText
        }
        throw new Error(`Hotwash API ${response.status}: ${describeDetail(detail)}`);
      }
      if (!parseJson) return text as T;
      if (!text) return undefined as T;
      return JSON.parse(text) as T;
    } finally {
      clearTimeout(timer);
    }
  }

  async listPlaybooks(
    filters: { category?: string; tag?: string; search?: string; limit?: number; offset?: number } = {},
  ): Promise<PlaybookListPage> {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(filters)) {
      if (value !== undefined && value !== "") params.set(key, String(value));
    }
    const qs = params.toString();
    let totalCountHeader: string | null = null;
    const response = await this.request<unknown>(
      `/api/playbooks${qs ? `?${qs}` : ""}`,
      {},
      true,
      this.maxResponseBytes,
      false,
      (res) => { totalCountHeader = res.headers.get("X-Total-Count"); },
    );
    if (!Array.isArray(response)) throw new Error("Invalid playbook list response");
    const totalCount = totalCountHeader === null ? response.length : Number(totalCountHeader);
    if (!Number.isSafeInteger(totalCount) || totalCount < response.length) {
      throw new Error("Invalid playbook total count");
    }
    return { playbooks: response as PlaybookSummary[], totalCount };
  }

  getPlaybook(id: number): Promise<PlaybookDetail> {
    return this.request<PlaybookDetail>(`/api/playbooks/${id}`);
  }

  createPlaybook(body: { title: string; description?: string; category?: string; tags?: string[]; content_markdown: string }): Promise<unknown> {
    return this.playbookWrite("/api/playbooks", "POST", body);
  }

  updatePlaybook(
    id: number,
    body: { title?: string; description?: string; category?: string; tags?: string[]; content_markdown?: string },
    expectedUpdatedAt: string,
  ): Promise<unknown> {
    return this.playbookWrite(`/api/playbooks/${id}`, "PUT", { ...body, expected_updated_at: expectedUpdatedAt });
  }

  // Never replay a write through redirects or expose backend error text.
  private async playbookWrite(path: string, method: "POST" | "PUT", body: object): Promise<unknown> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeout);
    try {
      const response = await fetch(`${this.baseUrl}${path}`, {
        method, body: JSON.stringify(body), redirect: "manual", signal: controller.signal,
        headers: this.headers({ "Content-Type": "application/json" }),
      });
      if (!response.ok) {
        await response.body?.cancel().catch(() => undefined);
        if (response.status === 409) throw new PlaybookConflictError();
        throw new Error(`Hotwash playbook write failed (HTTP ${response.status}); outcome not confirmed, inspect playbooks before retrying`);
      }
      return JSON.parse(await readBodyLimited(response, this.maxResponseBytes));
    } catch (error) {
      if (error instanceof PlaybookConflictError) throw error;
      if (error instanceof Error && error.message.startsWith("Hotwash playbook write failed")) throw error;
      throw new Error("Hotwash playbook write outcome not confirmed; inspect playbooks before retrying");
    } finally { clearTimeout(timer); }
  }

  startRun(payload: {
    playbook_id: number;
    incident_title: string;
    incident_id?: string;
    started_by?: string;
    context?: Record<string, unknown>;
  }): Promise<ExecutionSummary> {
    return this.request<ExecutionSummary>(`/api/executions`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  getRun(executionId: number): Promise<ExecutionDetail> {
    return this.request<ExecutionDetail>(`/api/executions/${executionId}`);
  }

  listRuns(filters: { status?: string; playbook_id?: number; limit?: number } = {}): Promise<ExecutionSummary[]> {
    const params = new URLSearchParams();
    if (filters.status) params.set("status", filters.status);
    if (filters.playbook_id !== undefined) params.set("playbook_id", String(filters.playbook_id));
    if (filters.limit !== undefined) params.set("limit", String(filters.limit));
    const qs = params.toString();
    return this.request<ExecutionSummary[]>(`/api/executions${qs ? `?${qs}` : ""}`);
  }

  // Read failures expose no backend text, request URLs or transport details.
  private async evidenceRead<T>(path: string): Promise<T> {
    try {
      return await this.request<T>(path);
    } catch {
      throw new Error("Hotwash read failed; evidence unavailable");
    }
  }

  getRunReport(executionId: number): Promise<RunReport> {
    return this.request(`/api/executions/${executionId}/report`, {}, true, this.maxResponseBytes, true);
  }

  getRunReportMarkdown(executionId: number): Promise<string> {
    return this.request(`/api/executions/${executionId}/report/markdown`,
      { headers: { Accept: "text/markdown" } }, false, this.maxResponseBytes, true);
  }

  exportRun(executionId: number): Promise<Record<string, unknown>> {
    return this.request(`/api/executions/${executionId}/export?format=evidence-record`,
      {}, true, Math.min(this.maxExportBytes, this.maxResponseBytes), true);
  }

  async checkFinding(candidate: FindingCheckRequest): Promise<FindingCheckResponse> {
    const params = new URLSearchParams({
      source: candidate.source,
      source_instance_ref: candidate.source_instance_ref,
      asset_id: candidate.asset_id,
      rule_id: candidate.rule_id,
      sha256: candidate.sha256,
    });
    if (candidate.run_id !== undefined) params.set("run_id", String(candidate.run_id));
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeout);
    try {
      // This fixed read never follows even a same-origin redirect. Keep legacy
      // request/redirect behavior unchanged for the other client methods.
      const response = await fetch(`${this.baseUrl}/api/integrations/thehive/finding-check?${params}`, {
        method: "GET", headers: this.headers(), signal: controller.signal, redirect: "manual",
      });
      if (!response.ok) {
        await response.body?.cancel().catch(() => undefined);
        throw new Error("Finding check unavailable");
      }
      return JSON.parse(await readBodyLimited(response, this.maxResponseBytes)) as FindingCheckResponse;
    } catch {
      throw new Error("Hotwash read failed; finding check unavailable");
    } finally {
      clearTimeout(timer);
    }
  }

  listCases(page: { offset?: number; limit?: number } = {}): Promise<ReadPage<CaseEvidence>> {
    return this.evidenceRead(`/api/integrations/thehive/cases${this.readPageQuery(page)}`);
  }

  getCase(caseId: string): Promise<ReadMetadata & { case: CaseEvidence }> {
    return this.evidenceRead(`/api/integrations/thehive/cases/${encodeURIComponent(caseId)}`);
  }

  listCaseObservables(caseId: string, page: { offset?: number; limit?: number } = {}): Promise<ReadPage<ObservableEvidence>> {
    return this.evidenceRead(`/api/integrations/thehive/cases/${encodeURIComponent(caseId)}/observables${this.readPageQuery(page)}`);
  }

  listCaseComments(caseId: string, page: { offset?: number; limit?: number } = {}): Promise<ReadPage<CommentEvidence>> {
    return this.evidenceRead(`/api/integrations/thehive/cases/${encodeURIComponent(caseId)}/comments${this.readPageQuery(page)}`);
  }

  getAnalyzerJob(jobId: string): Promise<ReadMetadata & { job: AnalyzerJobEvidence }> {
    return this.evidenceRead(`/api/integrations/thehive/analyzer-jobs/${encodeURIComponent(jobId)}`);
  }

  // Bounded TheHive connector writes. A write is never retried or redirected,
  // and failures expose only the HTTP status: no backend text, URL or key.
  private async thehiveWrite(action: string, body: Record<string, unknown>): Promise<unknown> {
    const failure = (status?: number) =>
      new Error(`Hotwash write failed${status ? ` (HTTP ${status})` : ""}; ${action} outcome not confirmed`);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeout);
    try {
      const response = await fetch(`${this.baseUrl}/api/integrations/thehive/actions/${action}`, {
        method: "POST",
        headers: this.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify(body),
        signal: controller.signal,
        redirect: "manual",
      });
      if (!response.ok) {
        await response.body?.cancel().catch(() => undefined);
        throw failure(response.status);
      }
      return JSON.parse(await readBodyLimited(response, this.maxResponseBytes));
    } catch (error) {
      throw error instanceof Error && error.message.startsWith("Hotwash write failed") ? error : failure();
    } finally {
      clearTimeout(timer);
    }
  }

  createCase(body: { title: string; description: string; severity: number; tlp: number; pap: number; tags: string[] }): Promise<unknown> {
    return this.thehiveWrite("create_case", body);
  }

  addCaseObservable(body: { case_id: string; data_type: string; data: string; message?: string; tlp: number; ioc: boolean }): Promise<unknown> {
    return this.thehiveWrite("add_observable", body);
  }

  addCaseComment(body: { case_id: string; message: string }): Promise<unknown> {
    return this.thehiveWrite("add_comment", body);
  }

  runAnalyzer(body: { artifact_id: string; analyzer_id: string }): Promise<unknown> {
    return this.thehiveWrite("run_analyzer", body);
  }

  private readPageQuery(page: { offset?: number; limit?: number }): string {
    const params = new URLSearchParams();
    if (page.offset !== undefined) params.set("offset", String(page.offset));
    if (page.limit !== undefined) params.set("limit", String(page.limit));
    return params.size ? `?${params}` : "";
  }

  advanceStep(
    executionId: number,
    nodeId: string,
    payload: { status?: string; assignee?: string; notes?: string; decision_taken?: string },
  ): Promise<ExecutionDetail> {
    return this.request<ExecutionDetail>(`/api/executions/${executionId}/steps/${encodeURIComponent(nodeId)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  }

  patchExecution(executionId: number, payload: { status?: string; notes?: string; confirm?: boolean }): Promise<ExecutionSummary> {
    return this.request<ExecutionSummary>(`/api/executions/${executionId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  }

  attachArtifact(executionId: number, nodeId: string, filename: string, content: Uint8Array, provenance: { source_tool?: string; source_ref?: string; observed_at?: string } = {}): Promise<ExecutionStep> {
    const form = new FormData();
    const blob = new Blob([content]);
    form.append("file", blob, filename);
    for (const [key, value] of Object.entries(provenance)) {
      if (value !== undefined) form.append(key, value);
    }
    return this.request<ExecutionStep>(
      `/api/executions/${executionId}/steps/${encodeURIComponent(nodeId)}/evidence`,
      { method: "POST", body: form },
    );
  }

  getTimeline(executionId: number): Promise<TimelineEvent[]> {
    return this.request<TimelineEvent[]>(`/api/executions/${executionId}/timeline`);
  }

  listSuggestions(filters: { state?: SuggestionState; mapping_id?: number; limit?: number } = {}): Promise<SuggestionSummary[]> {
    const params = new URLSearchParams();
    if (filters.state) params.set("state", filters.state);
    if (filters.mapping_id !== undefined) params.set("mapping_id", String(filters.mapping_id));
    if (filters.limit !== undefined) params.set("limit", String(filters.limit));
    const qs = params.toString();
    return this.request<SuggestionSummary[]>(`/api/ingest/suggestions${qs ? `?${qs}` : ""}`);
  }

  getSuggestion(suggestionId: number): Promise<SuggestionDetail> {
    return this.request<SuggestionDetail>(`/api/ingest/suggestions/${suggestionId}`);
  }

  acceptSuggestion(suggestionId: number): Promise<SuggestionAcceptResponse> {
    return this.request<SuggestionAcceptResponse>(
      `/api/ingest/suggestions/${suggestionId}/accept?confirm=true`,
      { method: "POST" },
    );
  }

  dismissSuggestion(suggestionId: number, reason?: string): Promise<SuggestionSummary> {
    const init: RequestInit = { method: "POST" };
    if (reason && reason.length > 0) {
      init.body = JSON.stringify({ reason });
    }
    return this.request<SuggestionSummary>(
      `/api/ingest/suggestions/${suggestionId}/dismiss?confirm=true`,
      init,
    );
  }
}
