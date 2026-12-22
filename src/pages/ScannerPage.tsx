import { useEffect, useState } from 'react';
import { Globe, Lock, Search, Server, ShieldCheck } from 'lucide-react';
import { api } from '../api/client';
import type { ScanRecord } from '../types';
import { RiskBadge } from '../components/RiskBadge';
import { ExplainablePanel } from '../components/ExplainablePanel';
import { RelationshipGraph } from '../components/RelationshipGraph';
import { ThreatTimelineView } from '../components/ThreatTimelineView';
import { PdfReportButton } from '../components/PdfReportButton';

export function ScannerPage({ selectedScanId }: { selectedScanId: string | null }) {
  const [urlInput, setUrlInput] = useState('');
  const [checkRedirects, setCheckRedirects] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeScan, setActiveScan] = useState<ScanRecord | null>(null);

  useEffect(() => {
    if (!selectedScanId) return;
    setError(null);
    api
      .getScanById(selectedScanId)
      .then((res) => setActiveScan(res))
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load scan.'));
  }, [selectedScanId]);

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim()) return;
    setScanning(true);
    setError(null);
    try {
      const result = await api.scanUrl(urlInput.trim(), checkRedirects);
      setActiveScan(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan failed.');
    } finally {
      setScanning(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {/* Scanner Form */}
      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">
              <Search size={16} color="var(--green-muted)" />
              Enhanced URL Security Scanner
            </h3>
            <p className="card-subtitle">
              Validates URLs, performs SSRF-protected DNS & IP intelligence lookups, and computes an explainable heuristic risk score. Suspicious URLs are never automatically opened.
            </p>
          </div>
          <span className="badge">
            <Lock size={12} />
            SSRF & Rebinding Guard Active
          </span>
        </div>

        <form onSubmit={handleScan} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
            <input
              className="input mono"
              style={{ flex: 1, minWidth: 260 }}
              type="text"
              placeholder="Enter URL or domain to analyze (e.g. https://example.org/login)"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
            />
            <button className="btn btn-primary" type="submit" disabled={scanning || !urlInput.trim()}>
              <ShieldCheck size={16} />
              {scanning ? 'Analyzing...' : 'Analyze URL'}
            </button>
          </div>

          <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5, color: 'var(--text-secondary)', cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={checkRedirects}
              onChange={(e) => setCheckRedirects(e.target.checked)}
              style={{ accentColor: 'var(--green-primary)' }}
            />
            Inspect HTTP redirect header safely (HEAD request without following redirects; blocked for private/rebinding IPs)
          </label>
        </form>

        {error && (
          <div className="alert-banner error" style={{ marginTop: 14 }}>
            {error}
          </div>
        )}
      </div>

      {/* Scan Result View */}
      {activeScan && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
          {/* Executive Summary Card */}
          <div className="card">
            <div className="card-header">
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                  <h3 className="card-title mono" style={{ fontSize: 16 }}>
                    {activeScan.submittedDomain}
                  </h3>
                  <RiskBadge level={activeScan.riskLevel} score={activeScan.riskScore} />
                  {activeScan.isDemo && <span className="badge badge-demo">Demonstration Fixture</span>}
                </div>
                <p className="card-subtitle mono" style={{ wordBreak: 'break-all' }}>
                  {activeScan.normalizedUrl}
                </p>
              </div>
              <PdfReportButton scan={activeScan} />
            </div>

            <div className="grid-4" style={{ gap: 12 }}>
              <div className="card-elevated">
                <div className="metric-label">Root Domain</div>
                <div className="mono" style={{ fontSize: 13.5, marginTop: 4 }}>{activeScan.rootDomain}</div>
              </div>
              <div className="card-elevated">
                <div className="metric-label">Protocol</div>
                <div className="mono" style={{ fontSize: 13.5, marginTop: 4 }}>{activeScan.protocol.toUpperCase()}</div>
              </div>
              <div className="card-elevated">
                <div className="metric-label">DNS Status</div>
                <div className="mono" style={{ fontSize: 13.5, marginTop: 4 }}>{activeScan.dns.lookupStatus}</div>
              </div>
              <div className="card-elevated">
                <div className="metric-label">Threat Intel Feeds</div>
                <div style={{ fontSize: 12.5, marginTop: 4 }}>{activeScan.threatIntel.summary}</div>
              </div>
            </div>

            {activeScan.redirectInfo?.note && (
              <div className="alert-banner" style={{ marginTop: 12 }}>
                <span>
                  <strong>Redirect Guard:</strong> {activeScan.redirectInfo.note}
                  {activeScan.redirectInfo.destination && (
                    <>
                      {' '}Destination: <span className="mono">{activeScan.redirectInfo.destination}</span> (
                      {activeScan.redirectInfo.destinationSafe ? 'SSRF Safe' : activeScan.redirectInfo.validationNote})
                    </>
                  )}
                </span>
              </div>
            )}
          </div>

          {/* DNS & IP Intelligence */}
          <div className="grid-2">
            <div className="card">
              <div className="card-header">
                <h3 className="card-title">
                  <Globe size={16} color="var(--green-muted)" />
                  DNS Records
                </h3>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10, fontSize: 12.5 }}>
                <div>
                  <div style={{ color: 'var(--text-secondary)' }}>A Records (IPv4)</div>
                  <div className="mono" style={{ marginTop: 2 }}>{activeScan.dns.aRecords.join(', ') || 'None'}</div>
                </div>
                <div>
                  <div style={{ color: 'var(--text-secondary)' }}>AAAA Records (IPv6)</div>
                  <div className="mono" style={{ marginTop: 2 }}>{activeScan.dns.aaaaRecords.join(', ') || 'None'}</div>
                </div>
                <div>
                  <div style={{ color: 'var(--text-secondary)' }}>NS Records</div>
                  <div className="mono" style={{ marginTop: 2 }}>{activeScan.dns.nsRecords.join(', ') || 'None'}</div>
                </div>
                <div>
                  <div style={{ color: 'var(--text-secondary)' }}>MX Records</div>
                  <div className="mono" style={{ marginTop: 2 }}>{activeScan.dns.mxRecords.join(', ') || 'None'}</div>
                </div>
                <div>
                  <div style={{ color: 'var(--text-secondary)' }}>CNAME Records</div>
                  <div className="mono" style={{ marginTop: 2 }}>{activeScan.dns.cnameRecords.join(', ') || 'None'}</div>
                </div>
              </div>
            </div>

            <div className="card">
              <div className="card-header">
                <h3 className="card-title">
                  <Server size={16} color="var(--green-muted)" />
                  IP Intelligence & Threat Feeds
                </h3>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                {activeScan.ipIntel.map((ip) => (
                  <div key={ip.ip} className="card-elevated" style={{ fontSize: 12.5 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <span className="mono" style={{ fontWeight: 600 }}>{ip.ip}</span>
                      <span className="badge">{ip.asn || 'ASN N/A'}</span>
                    </div>
                    <div style={{ color: 'var(--text-secondary)', marginTop: 4 }}>
                      Hosting: {ip.hostingProvider || 'Unavailable'} · ISP: {ip.isp || 'Unavailable'}
                    </div>
                    <div style={{ color: 'var(--text-secondary)', marginTop: 2 }}>
                      Location: {[ip.city, ip.region, ip.country].filter(Boolean).join(', ') || 'Unavailable'}
                    </div>
                  </div>
                ))}
                {activeScan.ipIntel.length === 0 && (
                  <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>No public IP addresses resolved.</div>
                )}

                <div style={{ borderTop: '1px solid var(--border-color)', paddingTop: 10, display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div style={{ fontSize: 12, color: 'var(--text-secondary)', fontWeight: 600 }}>External Threat Intel</div>
                  {activeScan.threatIntel.providers.map((p) => (
                    <div key={p.provider} style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12.5, gap: 8 }}>
                      <span>{p.provider}</span>
                      <span style={{ color: 'var(--text-secondary)', textAlign: 'right' }}>{p.summary}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>

          {/* Explainable Phishing Detection */}
          <ExplainablePanel result={activeScan.indicators} />

          {/* Domain-IP Relationship Explorer */}
          <RelationshipGraph graph={activeScan.relationshipGraph} />

          {/* Historical Threat Intelligence Timeline */}
          {activeScan.timeline && <ThreatTimelineView timeline={activeScan.timeline} />}
        </div>
      )}
    </div>
  );
}
