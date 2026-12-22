import { useEffect, useMemo, useState } from 'react';
import { Server, Search } from 'lucide-react';
import { api } from '../api/client';
import type { IpIntelRecord } from '../types';

export function IpExplorerPage() {
  const [ips, setIps] = useState<IpIntelRecord[]>([]);
  const [query, setQuery] = useState('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .getIpIntel(true)
      .then((res) => setIps(res.ips))
      .finally(() => setLoading(false));
  }, []);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return ips;
    return ips.filter(
      (i) =>
        i.ip.toLowerCase().includes(q) ||
        (i.asn || '').toLowerCase().includes(q) ||
        (i.hostingProvider || '').toLowerCase().includes(q) ||
        (i.country || '').toLowerCase().includes(q) ||
        (i.domains || []).some((d) => d.toLowerCase().includes(q))
    );
  }, [ips, query]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">
              <Server size={16} color="var(--green-muted)" />
              IP Intelligence Explorer
            </h3>
            <p className="card-subtitle">
              Inspect resolved IPv4/IPv6 infrastructure, ASNs, hosting providers, and associated scanned domains.
            </p>
          </div>
          <span className="badge">{filtered.length} IP(s)</span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 16 }}>
          <Search size={15} color="var(--text-secondary)" />
          <input
            className="input"
            placeholder="Filter by IP, ASN, hosting provider, country, or domain..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>

        {loading ? (
          <div style={{ color: 'var(--text-secondary)' }}>Loading IP intelligence...</div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>IP Address</th>
                  <th>ASN</th>
                  <th>Hosting / ISP</th>
                  <th>Location</th>
                  <th>Associated Domains</th>
                  <th>Max Risk</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((item) => (
                  <tr key={item.ip}>
                    <td>
                      <div className="mono" style={{ fontWeight: 600 }}>{item.ip}</div>
                      <div style={{ fontSize: 11, color: 'var(--text-secondary)' }}>{item.version}</div>
                    </td>
                    <td className="mono">{item.asn || 'Unavailable'}</td>
                    <td>
                      <div>{item.hostingProvider || 'Unavailable'}</div>
                      {item.isp && item.isp !== item.hostingProvider && (
                        <div style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>{item.isp}</div>
                      )}
                    </td>
                    <td>{[item.city, item.country].filter(Boolean).join(', ') || 'Unavailable'}</td>
                    <td>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                        {(item.domains || []).map((d) => (
                          <span key={d} className="badge mono" style={{ fontSize: 11 }}>
                            {d}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="mono">{item.maxRiskScore ?? 0}/100</td>
                  </tr>
                ))}
                {filtered.length === 0 && (
                  <tr>
                    <td colSpan={6} style={{ color: 'var(--text-secondary)' }}>
                      No matching IP intelligence records found.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
