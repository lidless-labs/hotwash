/**
 * API Client for Hotwash
 *
 * Typed fetch wrappers for CRUD + version history.
 */

import { PlaybookGraph } from '../types';
import { authHeaders } from './auth';

export const API_BASE_URL = (import.meta.env.VITE_API_URL || 'http://localhost:8000').replace(/\/$/, '');

export interface ApiErrorResponse {
  detail?: string;
  error?: string;
  message?: string;
  [key: string]: any;
}

export class ApiClientError extends Error {
  status: number;
  data: ApiErrorResponse | null;

  constructor(message: string, status: number, data: ApiErrorResponse | null) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

export interface ApiTag {
  id: number;
  name: string;
}

export interface ApiPlaybookSummary {
  id: number;
  title: string;
  description?: string;
  category?: string;
  tags?: ApiTag[];
  created_at?: string;
  updated_at?: string;
  node_count?: number;
  edge_count?: number;
  graph_json?: PlaybookGraph;
  content_markdown?: string;
}

export interface ApiPlaybook extends ApiPlaybookSummary {
  content_markdown: string;
  graph_json?: PlaybookGraph;
}

export interface ApiPlaybookVersion {
  version_number: number;
  content_markdown: string;
  graph_json?: PlaybookGraph;
  created_at?: string;
  change_summary?: string;
}

export interface LoadingState<T> {
  loading: boolean;
  error: ApiClientError | null;
  data: T | null;
}

export function createLoadingState<T>(data: T | null = null): LoadingState<T> {
  return { loading: false, error: null, data };
}

export async function runWithLoading<T>(
  setState: (state: LoadingState<T>) => void,
  task: () => Promise<T>
): Promise<T | null> {
  setState({ loading: true, error: null, data: null });
  try {
    const data = await task();
    setState({ loading: false, error: null, data });
    return data;
  } catch (err) {
    const error = err instanceof ApiClientError ? err : new ApiClientError('Unknown error', 0, null);
    setState({ loading: false, error, data: null });
    return null;
  }
}

const jsonHeaders = {
  'Content-Type': 'application/json',
};

async function parseJsonSafe(response: Response): Promise<any | null> {
  const text = await response.text();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

async function requestWithResponse<T>(path: string, options: RequestInit = {}): Promise<{ data: T; response: Response }> {
  const url = `${API_BASE_URL}${path}`;
  const response = await fetch(url, {
    ...options,
    headers: {
      ...jsonHeaders,
      ...authHeaders(),
      ...(options.headers || {}),
    },
  });

  if (!response.ok) {
    const data = await parseJsonSafe(response);
    const message =
      data?.detail ||
      data?.error ||
      data?.message ||
      response.statusText ||
      'Request failed';
    throw new ApiClientError(message, response.status, data);
  }

  const data = await parseJsonSafe(response);
  return { data: data as T, response };
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const { data } = await requestWithResponse<T>(path, options);
  return data;
}

export interface ListPlaybooksFilters {
  category?: string;
  tag?: string;
  search?: string;
  sort?: string;
  order?: 'asc' | 'desc';
  limit?: number;
  offset?: number;
}

export interface PlaybookPage {
  playbooks: ApiPlaybookSummary[];
  totalCount: number;
}

export async function listPlaybooksPage(filters: ListPlaybooksFilters = {}): Promise<PlaybookPage> {
  const params = new URLSearchParams();
  Object.entries(filters).forEach(([key, value]) => {
    if (value !== undefined && value !== '') params.set(key, String(value));
  });
  const qs = params.toString();
  const { data, response } = await requestWithResponse<ApiPlaybookSummary[]>(
    `/api/playbooks${qs ? `?${qs}` : ''}`
  );
  const headerCount = response.headers.get('X-Total-Count');
  return {
    playbooks: data,
    totalCount: headerCount === null ? data.length : Number(headerCount),
  };
}

export function listPlaybooks(filters: ListPlaybooksFilters = {}): Promise<ApiPlaybookSummary[]> {
  return listPlaybooksPage(filters).then((page) => page.playbooks);
}

export const PLAYBOOK_PAGE_SIZE = 200;

export async function listAllPlaybooks(
  fetchPage: typeof listPlaybooksPage = listPlaybooksPage
): Promise<ApiPlaybookSummary[]> {
  const firstPage = await fetchPage({ limit: PLAYBOOK_PAGE_SIZE, offset: 0 });
  const playbooks = [...firstPage.playbooks];

  for (let offset = PLAYBOOK_PAGE_SIZE; offset < firstPage.totalCount; offset += PLAYBOOK_PAGE_SIZE) {
    const page = await fetchPage({ limit: PLAYBOOK_PAGE_SIZE, offset });
    playbooks.push(...page.playbooks);
    if (page.playbooks.length === 0) break;
  }

  return playbooks;
}

export function getPlaybook(id: string | number): Promise<ApiPlaybook> {
  return request<ApiPlaybook>(`/api/playbooks/${encodeURIComponent(String(id))}`);
}

export interface CreatePlaybookPayload {
  title: string;
  description?: string;
  category?: string;
  content_markdown: string;
  tags?: string[];
}

export function createPlaybook(data: CreatePlaybookPayload): Promise<ApiPlaybook> {
  return request<ApiPlaybook>('/api/playbooks', {
    method: 'POST',
    body: JSON.stringify(data),
  });
}

export interface UpdatePlaybookPayload {
  title?: string;
  description?: string;
  category?: string;
  content_markdown?: string;
  tags?: string[];
}

export function updatePlaybook(id: string | number, data: UpdatePlaybookPayload): Promise<ApiPlaybook> {
  return request<ApiPlaybook>(`/api/playbooks/${encodeURIComponent(String(id))}`,
    {
      method: 'PUT',
      body: JSON.stringify(data),
    }
  );
}

export async function deletePlaybook(id: string | number): Promise<{ success: boolean } | null> {
  return request<{ success: boolean } | null>(`/api/playbooks/${encodeURIComponent(String(id))}`,
    { method: 'DELETE' }
  );
}

export function duplicatePlaybook(id: string | number): Promise<ApiPlaybook> {
  return request<ApiPlaybook>(`/api/playbooks/${encodeURIComponent(String(id))}/duplicate`, {
    method: 'POST',
  });
}

export function getVersions(id: string | number): Promise<ApiPlaybookVersion[]> {
  return request<ApiPlaybookVersion[]>(`/api/playbooks/${encodeURIComponent(String(id))}/versions`);
}

export function getVersion(id: string | number, versionNumber: number): Promise<ApiPlaybookVersion> {
  return request<ApiPlaybookVersion>(`/api/playbooks/${encodeURIComponent(String(id))}/versions/${versionNumber}`);
}

export type ExportFormat = 'markdown' | 'mermaid' | 'json';

async function requestText(path: string, options: RequestInit = {}): Promise<string> {
  const url = `${API_BASE_URL}${path}`;
  const response = await fetch(url, {
    ...options,
    headers: {
      ...authHeaders(),
      ...(options.headers || {}),
    },
  });

  if (!response.ok) {
    const data = await parseJsonSafe(response);
    const message =
      data?.detail ||
      data?.error ||
      data?.message ||
      response.statusText ||
      'Request failed';
    throw new ApiClientError(message, response.status, data);
  }

  return response.text();
}

export async function exportPlaybook(id: string | number, format: ExportFormat): Promise<string | Record<string, any>> {
  const path = `/api/playbooks/${encodeURIComponent(String(id))}/export?format=${format}`;
  if (format === 'json') {
    return request<Record<string, any>>(path);
  }
  return requestText(path);
}

export function importPlaybook(data: Record<string, any>): Promise<ApiPlaybook> {
  return request<ApiPlaybook>('/api/playbooks/import', {
    method: 'POST',
    body: JSON.stringify(data),
  });
}

export interface BulkImportResultItem {
  filename?: string;
  status?: string;
  playbook_id?: number;
  error?: string;
  [key: string]: any;
}

export async function bulkImportPlaybooks(files: File[]): Promise<BulkImportResultItem[]> {
  const formData = new FormData();
  files.forEach((file) => formData.append('files', file));

  const url = `${API_BASE_URL}/api/playbooks/import/bulk`;
  const response = await fetch(url, {
    method: 'POST',
    body: formData,
    headers: {
      ...authHeaders(),
    },
  });

  if (!response.ok) {
    const data = await parseJsonSafe(response);
    const message =
      data?.detail ||
      data?.error ||
      data?.message ||
      response.statusText ||
      'Request failed';
    throw new ApiClientError(message, response.status, data);
  }

  const data = await parseJsonSafe(response);
  if (Array.isArray(data)) return data as BulkImportResultItem[];
  if (Array.isArray(data?.results)) return data.results as BulkImportResultItem[];
  return [];
}

export interface ShareResponse {
  share_url: string;
  token: string;
}

export function createShareLink(id: string | number): Promise<ShareResponse> {
  return request<ShareResponse>(`/api/playbooks/${encodeURIComponent(String(id))}/share`, {
    method: 'POST',
  });
}

export function revokeShareLink(id: string | number): Promise<{ success?: boolean } | null> {
  return request<{ success?: boolean } | null>(`/api/playbooks/${encodeURIComponent(String(id))}/share`, {
    method: 'DELETE',
  });
}

export function getSharedPlaybook(token: string): Promise<ApiPlaybook> {
  return request<ApiPlaybook>(`/api/shared/${encodeURIComponent(token)}`);
}

// --- Ingest suggestion schemas (mirror api/schemas.py) ---

export interface ApiMappingRef {
  id: number;
  name: string;
  playbook_id: number;
  mode: string;
  rule_id_pattern?: string | null;
  rule_groups_pattern?: string | null;
  agent_name_pattern?: string | null;
  cooldown_seconds: number;
  has_hmac_secret: boolean;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface ApiSuggestionSummary {
  id: number;
  mapping_id: number;
  playbook_id: number;
  state: string;
  fingerprint: string;
  rule_id?: string | null;
  agent_id?: string | null;
  agent_name?: string | null;
  description?: string | null;
  accepted_execution_id?: number | null;
  created_at: string;
  resolved_at?: string | null;
}

export interface ApiSuggestionDetail extends ApiSuggestionSummary {
  alert_payload: Record<string, any>;
  mapping: ApiMappingRef;
  playbook_title?: string | null;
}

export interface ApiExecutionSummary {
  id: number;
  playbook_id: number;
  playbook_title?: string | null;
  incident_title: string;
  incident_id?: string | null;
  status: string;
  started_by?: string | null;
  started_at: string;
  completed_at?: string | null;
  steps_total?: number;
  steps_completed?: number;
}

export interface ApiSuggestionAcceptResponse {
  execution: ApiExecutionSummary;
  already_accepted: boolean;
}

export interface ListSuggestionsFilters {
  state?: string;
  mapping_id?: number;
}

export function listSuggestions(
  filters: ListSuggestionsFilters = {}
): Promise<ApiSuggestionSummary[]> {
  const params = new URLSearchParams();
  if (filters.state) params.set('state', filters.state);
  if (filters.mapping_id !== undefined && !Number.isNaN(filters.mapping_id)) {
    params.set('mapping_id', String(filters.mapping_id));
  }
  const qs = params.toString();
  return request<ApiSuggestionSummary[]>(
    `/api/ingest/suggestions${qs ? `?${qs}` : ''}`
  );
}

export function getSuggestion(id: number | string): Promise<ApiSuggestionDetail> {
  return request<ApiSuggestionDetail>(
    `/api/ingest/suggestions/${encodeURIComponent(String(id))}`
  );
}

export function acceptSuggestion(
  id: number | string
): Promise<ApiSuggestionAcceptResponse> {
  return request<ApiSuggestionAcceptResponse>(
    `/api/ingest/suggestions/${encodeURIComponent(String(id))}/accept?confirm=true`,
    { method: 'POST' }
  );
}

export function dismissSuggestion(
  id: number | string,
  reason?: string
): Promise<ApiSuggestionSummary> {
  const trimmed = typeof reason === 'string' ? reason.trim() : '';
  const init: RequestInit = { method: 'POST' };
  if (trimmed.length > 0) {
    init.body = JSON.stringify({ reason: trimmed });
  }
  return request<ApiSuggestionSummary>(
    `/api/ingest/suggestions/${encodeURIComponent(String(id))}/dismiss?confirm=true`,
    init
  );
}
