import type {
  AnalyzeContractBody,
  ApiErrorBody,
  DashboardSummary,
  HealthStatus,
  Paginated,
  ReportListQuery,
  ReportSummary,
  ScanReport,
  ThreatLookupResult,
  ThreatRecordDto,
  ThreatReportBody,
  VerifyAssetBody,
} from '@stellar-shield/shared';

export class ApiRequestError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
    public readonly details?: unknown,
  ) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, {
      credentials: 'include',
      ...init,
      headers: { ...(init?.body ? { 'content-type': 'application/json' } : {}), ...init?.headers },
    });
  } catch {
    throw new ApiRequestError(
      0,
      'NETWORK_ERROR',
      'Could not reach the Stellar Shield API. Is it running?',
    );
  }
  const text = await res.text();
  let body: unknown = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    // Non-JSON body (e.g. a proxy error page)
  }
  if (!res.ok) {
    const err = (body as ApiErrorBody | null)?.error;
    // Health returns 503 with a full body when degraded; let callers read it.
    if (res.status === 503 && body && !err) return body as T;
    throw new ApiRequestError(
      res.status,
      err?.code ?? 'HTTP_ERROR',
      err?.message ?? `Request failed (HTTP ${res.status}).`,
      err?.details,
    );
  }
  return body as T;
}

const qs = (params: Record<string, unknown>) =>
  new URLSearchParams(
    Object.entries(params)
      .filter(([, v]) => v !== undefined && v !== null && v !== '')
      .map(([k, v]) => [k, String(v)]),
  ).toString();

const post = <T>(path: string, data: unknown) =>
  request<T>(path, { method: 'POST', body: JSON.stringify(data) });

export const api = {
  health: () => request<HealthStatus>('/api/v1/health'),
  scanTransaction: (xdr: string) => post<ScanReport>('/api/v1/transactions/scan', { xdr }),
  scanTransactionHash: (hash: string) =>
    request<ScanReport>(`/api/v1/transactions/${encodeURIComponent(hash)}`),
  scanWallet: (address: string) =>
    request<ScanReport>(`/api/v1/wallets/${encodeURIComponent(address)}/scan`),
  verifyAsset: (body: VerifyAssetBody) => post<ScanReport>('/api/v1/assets/verify', body),
  analyzeContract: (body: AnalyzeContractBody) =>
    post<ScanReport>('/api/v1/contracts/analyze', body),
  threatLookup: (id: string) =>
    request<ThreatLookupResult>(`/api/v1/threats/${encodeURIComponent(id)}`),
  threatRecords: (params: { page?: number; status?: string }) =>
    request<Paginated<ThreatRecordDto>>(`/api/v1/threats?${qs(params)}`),
  reportThreat: (body: ThreatReportBody) =>
    post<{ id: string; status: string; message: string }>('/api/v1/threats/report', body),
  reports: (q: Partial<ReportListQuery>) =>
    request<Paginated<ReportSummary>>(`/api/v1/reports?${qs(q)}`),
  report: (id: string) => request<ScanReport>(`/api/v1/reports/${encodeURIComponent(id)}`),
  exportUrl: (id: string, format: 'json' | 'md') =>
    `/api/v1/reports/${encodeURIComponent(id)}/export?format=${format}`,
  dashboard: () => request<DashboardSummary>('/api/v1/dashboard/summary'),
};
