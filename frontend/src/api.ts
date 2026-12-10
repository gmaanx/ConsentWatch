import type {
  AuditDetailResponse,
  AuditRunRecord,
  CSVValidationResult,
  ExecutionLogEntry,
  OverviewResponse,
  ReportRow,
  UKEnvironmentCheck,
  WebsiteDetailResponse,
} from './types';

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      if (body?.detail) detail = String(body.detail);
    } catch {
      // keep status text
    }
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export const api = {
  getOverview: (runId?: string) =>
    fetchJson<OverviewResponse>(
      runId ? `/api/overview?run_id=${encodeURIComponent(runId)}` : '/api/overview',
    ),

  checkUkEnvironment: () => fetchJson<UKEnvironmentCheck>('/api/uk-check'),

  listAudits: () => fetchJson<AuditRunRecord[]>('/api/audits'),

  getAudit: (runId: string) =>
    fetchJson<AuditDetailResponse>(`/api/audits/${encodeURIComponent(runId)}`),

  getLogs: (runId: string, afterId = 0) =>
    fetchJson<ExecutionLogEntry[]>(
      `/api/audits/${encodeURIComponent(runId)}/logs?after_id=${afterId}`,
    ),

  previewCsv: (file: File, allowLocalTestTargets: boolean) => {
    const fd = new FormData();
    fd.append('file', file);
    fd.append('allow_local_test_targets', String(allowLocalTestTargets));
    return fetchJson<CSVValidationResult>('/api/audits/preview', {
      method: 'POST',
      body: fd,
    });
  },

  startAudit: (params: {
    file: File;
    concurrency: number;
    before_observation_s: number;
    post_consent_observation_s: number;
    banner_wait_ms: number;
    strict_uk: boolean;
    skip_uk_preflight: boolean;
    capture_screenshots: boolean;
    anonymise_export: boolean;
    allow_local_test_targets: boolean;
  }) => {
    const fd = new FormData();
    fd.append('file', params.file);
    fd.append('concurrency', String(params.concurrency));
    fd.append('before_observation_s', String(params.before_observation_s));
    fd.append('post_consent_observation_s', String(params.post_consent_observation_s));
    fd.append('banner_wait_ms', String(params.banner_wait_ms));
    fd.append('strict_uk', String(params.strict_uk));
    fd.append('skip_uk_preflight', String(params.skip_uk_preflight));
    fd.append('capture_screenshots', String(params.capture_screenshots));
    fd.append('anonymise_export', String(params.anonymise_export));
    fd.append('allow_local_test_targets', String(params.allow_local_test_targets));
    return fetchJson<{ run_id: string; valid_websites: number }>('/api/audits/start', {
      method: 'POST',
      body: fd,
    });
  },

  cancelAudit: (runId: string) =>
    fetchJson<{ run_id: string; cancellation_requested: boolean }>(
      `/api/audits/${encodeURIComponent(runId)}/cancel`,
      { method: 'POST' },
    ),

  resumeAudit: (runId: string) =>
    fetchJson<{ run_id: string; resumed: boolean }>(
      `/api/audits/${encodeURIComponent(runId)}/resume`,
      { method: 'POST' },
    ),

  retryAudit: (runId: string, includeInconclusive = false) =>
    fetchJson<{ run_id: string; retrying: boolean }>(
      `/api/audits/${encodeURIComponent(runId)}/retry?include_inconclusive=${includeInconclusive}`,
      { method: 'POST' },
    ),

  getWebsiteDetail: (runId: string, websiteId: string) =>
    fetchJson<WebsiteDetailResponse>(
      `/api/audits/${encodeURIComponent(runId)}/websites/${encodeURIComponent(websiteId)}`,
    ),

  queryReports: (
    runId: string,
    filters: {
      website?: string;
      scenario?: string;
      cmp_name?: string;
      tracker?: string;
      status?: string;
    },
  ) => {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(filters)) {
      if (v && v.trim()) qs.set(k, v.trim());
    }
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return fetchJson<{ run_id: string; count: number; rows: ReportRow[] }>(
      `/api/audits/${encodeURIComponent(runId)}/reports${suffix}`,
    );
  },

  exportUrl: (runId: string, artifact: string) =>
    `/api/audits/${encodeURIComponent(runId)}/export/${encodeURIComponent(artifact)}`,
};
