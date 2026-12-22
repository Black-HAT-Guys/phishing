import { useEffect, useState } from 'react';
import {
  Activity,
  BarChart3,
  Clock,
  Eye,
  FlaskConical,
  Globe,
  RefreshCw,
  Server,
  Shield,
} from 'lucide-react';
import { api } from '../api/client';
import type { DashboardData } from '../types';
import { RiskBadge } from '../components/RiskBadge';
import { RelationshipGraph } from '../components/RelationshipGraph';

export function DashboardPage({
  onSelectScan,
  onNavigate,
}: {
  onSelectScan: (scanId: string) => void;
  onNavigate: (tab: string) => void;
}) {
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [includeDemo, setIncludeDemo] = useState(true);

  const loadDashboard = async (demoFlag = includeDemo) => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getDashboard(demoFlag);
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load dashboard.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadDashboard(includeDemo);
  }, [includeDemo]);

  const handleSeedDemo = async () => {
    await api.seedDemo();
    await loadDashboard(true);
  };

  if (loading && !data) {
    return <div className="card">Loading threat intelligence dashboard...</div>;
  }

  if (error) {
    return <div className="alert-banner error">{error}</div>;
  }

  if (!data) return null;

  const { stats, riskDistribution, ipOverview, recentScans, featuredGraph, featuredGraphDomain, recentTimelines } = data;
  const maxDist = Math.max(...riskDistribution.map((d) => d.count), 1);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {/* Action Bar */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <label style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 13, color: 'var(--text-secondary)', cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={includeDemo}
              onChange={(e) => setIncludeDemo(e.target.checked)}
              style={{ accentColor: 'var(--green-primary)' }}
            />
            Include Demonstration Fixtures
          </label>
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          {stats.totalScans === 0 && (
            <button className="btn" onClick={handleSeedDemo} type="button">
              <FlaskConical size={15} />
              Load Demo Fixtures
            </button>
          )}
          <button className="btn" onClick={() => loadDashboard(includeDemo)} type="button">
            <RefreshCw size={15} />
            Refresh
          </button>
          <button className="btn btn-primary" onClick={() => onNavigate('scanner')} type="button">
            <Shield size={15} />
            New URL Scan
          </button>
        </div>
      </div>

      {/* Top 4 KPIs */}
      <div className="grid-4">
        <div className="card">
          <div className="metric-label">Total Scans</div>
          <div className="metric-value mono">{stats.totalScans}</div>
          <div className="metric-foot">Persisted in local SQLite</div>
        </div>
        <div className="card">
          <div className="metric-label">Low-Suspicion URLs</div>
          <div className="metric-value mono" style={{ color: 'var(--risk-low-text)' }}>
            {stats.lowSuspicionCount}
          </div>
          <div className="metric-foot">Heuristic score 0–29</div>
        </div>
        <div className="card">
          <div className="metric-label">Suspicious URLs</div>
          <div className="metric-value mono" style={{ color: 'var(--risk-med-text)' }}>
            {stats.suspiciousCount}
          </div>
          <div className="metric-foot">Heuristic score 30–64</div>
        </div>
        <div className="card">
          <div className="metric-label">High-Risk URLs</div>
          <div className="metric-value mono" style={{ color: 'var(--risk-high-text)' }}>
            {stats.highRiskCount}
          </div>
          <div className="metric-foot">Heuristic score 65–100</div>
        </div>
      </div>

      {/* Risk Distribution + Threat Intelligence & IP Summary */}
      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">
              <BarChart3 size={16} color="var(--green-muted)" />
              Risk Distribution
            </h3>
            <span className="badge">{stats.totalScans} total</span>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {riskDistribution.map((item) => {
              const pct = stats.totalScans > 0 ? Math.round((item.count / stats.totalScans) * 100) : 0;
              const barWidth = Math.round((item.count / maxDist) * 100);
              const color =
                item.level === 'high'
                  ? 'var(--risk-high-text)'
                  : item.level === 'suspicious'
                  ? 'var(--risk-med-text)'
                  : 'var(--green-muted)';
              return (
                <div key={item.level} style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 13 }}>
                    <span>{item.label}</span>
                    <span className="mono" style={{ color: 'var(--text-secondary)' }}>
                      {item.count} ({pct}%)
                    </span>
                  </div>
                  <div className="progress-track">
                    <div className="progress-fill" style={{ width: `${barWidth}%`, backgroundColor: color }} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">
              <Activity size={16} color="var(--green-muted)" />
              Threat Intelligence & IP Overview
            </h3>
          </div>
          <div className="grid-3" style={{ gap: 12 }}>
            <div className="card-elevated">
              <div className="metric-label">Unique IPs</div>
              <div className="metric-value mono" style={{ fontSize: 22 }}>{stats.uniqueIps}</div>
            </div>
            <div className="card-elevated">
              <div className="metric-label">Unique ASNs</div>
              <div className="metric-value mono" style={{ fontSize: 22 }}>{stats.uniqueAsns}</div>
            </div>
            <div className="card-elevated">
              <div className="metric-label">TI-Enriched Scans</div>
              <div className="metric-value mono" style={{ fontSize: 22 }}>{stats.feedsAvailableScans}</div>
            </div>
          </div>
          <div style={{ marginTop: 14, display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>Top Observed IP Infrastructure</div>
            {ipOverview.slice(0, 3).map((ip) => (
              <div
                key={ip.ip}
                className="card-elevated"
                style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '9px 12px' }}
              >
                <div>
                  <span className="mono" style={{ fontSize: 13, fontWeight: 600 }}>{ip.ip}</span>
                  <span style={{ fontSize: 12, color: 'var(--text-secondary)', marginLeft: 8 }}>
                    {ip.hostingProvider || ip.isp || 'Unknown Provider'}
                  </span>
                </div>
                <span className="badge mono">{ip.asn || 'No ASN'}</span>
              </div>
            ))}
            {ipOverview.length === 0 && (
              <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
                No public IP observations recorded yet.
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Domain-IP Relationship Visualization */}
      <RelationshipGraph
        graph={featuredGraph}
        title={
          featuredGraphDomain
            ? `Domain–IP Relationship Visualization — ${featuredGraphDomain}`
            : 'Domain–IP Relationship Visualization'
        }
        compact
      />

      {/* Recent Scans & Recent Threat Timeline */}
      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">
              <Globe size={16} color="var(--green-muted)" />
              Recent Scans
            </h3>
            <span className="badge">{recentScans.length} shown</span>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Domain / URL</th>
                  <th>Risk</th>
                  <th>Scanned</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {recentScans.map((scan) => (
                  <tr key={scan.id}>
                    <td>
                      <div className="mono" style={{ fontSize: 12.5, fontWeight: 600 }}>
                        {scan.submittedDomain}
                      </div>
                      <div style={{ fontSize: 11.5, color: 'var(--text-secondary)', maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {scan.normalizedUrl}
                      </div>
                    </td>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <RiskBadge level={scan.riskLevel} score={scan.riskScore} />
                        {scan.isDemo && <span className="badge badge-demo">Demo</span>}
                      </div>
                    </td>
                    <td className="mono" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                      {new Date(scan.createdAt).toLocaleDateString()}
                    </td>
                    <td>
                      <button
                        className="btn btn-sm"
                        onClick={() => onSelectScan(scan.id)}
                        type="button"
                      >
                        <Eye size={13} />
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
                {recentScans.length === 0 && (
                  <tr>
                    <td colSpan={4} style={{ color: 'var(--text-secondary)' }}>
                      No scans recorded yet. Run a scan or load demonstration fixtures.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">
              <Clock size={16} color="var(--green-muted)" />
              Recent Threat Timeline
            </h3>
            <button className="btn btn-sm" onClick={() => onNavigate('timeline')} type="button">
              View All
            </button>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {recentTimelines.map((tl) => (
              <div key={tl.domain} className="card-elevated" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
                <div>
                  <div className="mono" style={{ fontSize: 13, fontWeight: 600 }}>{tl.domain}</div>
                  <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 3 }}>
                    {tl.totalObservations} observation(s) · {tl.changesSummary.length} recorded change(s)
                  </div>
                </div>
                <span className="badge">
                  <Server size={12} />
                  {tl.hasHistoricalData ? 'Tracked' : 'Single Scan'}
                </span>
              </div>
            ))}
            {recentTimelines.length === 0 && (
              <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
                No domain observations stored yet.
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
