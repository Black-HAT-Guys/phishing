import type { DashboardData, DomainTimeline, IpIntelRecord, PublicSettings, ScanRecord } from '../types';

async function request<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(options?.headers || {}) },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  scanUrl: (url: string, checkRedirects = false) =>
    request<ScanRecord>('/api/scan', {
      method: 'POST',
      body: JSON.stringify({ url, checkRedirects }),
    }),

  getDashboard: (includeDemo = true) =>
    request<DashboardData>(`/api/dashboard?includeDemo=${includeDemo}`),

  getScans: (limit = 50, includeDemo = true) =>
    request<{ scans: ScanRecord[] }>(`/api/scans?limit=${limit}&includeDemo=${includeDemo}`),

  getScanById: (id: string) => request<ScanRecord>(`/api/scans/${encodeURIComponent(id)}`),

  getIpIntel: (includeDemo = true) =>
    request<{ ips: IpIntelRecord[] }>(`/api/ip-intel?includeDemo=${includeDemo}`),

  getTimelines: () =>
    request<{ domains: Array<{ domain: string; observation_count: number; last_observed: string }>; timelines: DomainTimeline[] }>(
      '/api/timeline'
    ),

  getDomainTimeline: (domain: string) =>
    request<DomainTimeline>(`/api/timeline/${encodeURIComponent(domain)}`),

  getSettings: () => request<{ settings: PublicSettings }>('/api/settings'),

  updateSettings: (payload: Record<string, string>) =>
    request<{ settings: PublicSettings; saved: boolean }>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  seedDemo: () =>
    request<{ seededScans: number; demoDomain: string; safeDomain: string; message: string }>('/api/demo/seed', {
      method: 'POST',
    }),

  clearDemo: () =>
    request<{ cleared: boolean }>('/api/demo/clear', {
      method: 'DELETE',
    }),
};
