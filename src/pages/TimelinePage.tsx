import { useEffect, useState } from 'react';
import { Clock } from 'lucide-react';
import { api } from '../api/client';
import type { DomainTimeline } from '../types';
import { ThreatTimelineView } from '../components/ThreatTimelineView';

export function TimelinePage() {
  const [timelines, setTimelines] = useState<DomainTimeline[]>([]);
  const [selectedDomain, setSelectedDomain] = useState<string>('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .getTimelines()
      .then((res) => {
        setTimelines(res.timelines);
        if (res.timelines.length > 0) {
          setSelectedDomain(res.timelines[0].domain);
        }
      })
      .finally(() => setLoading(false));
  }, []);

  const currentTimeline = timelines.find((t) => t.domain === selectedDomain) || timelines[0];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">
              <Clock size={16} color="var(--green-muted)" />
              Historical Threat Intelligence Monitor
            </h3>
            <p className="card-subtitle">
              Compare DNS A/AAAA records, IPs, ASN, hosting providers, reputation, and risk scores across repeated scans.
            </p>
          </div>
          <span className="badge">{timelines.length} tracked domain(s)</span>
        </div>

        {loading ? (
          <div style={{ color: 'var(--text-secondary)' }}>Loading timelines...</div>
        ) : timelines.length === 0 ? (
          <div style={{ color: 'var(--text-secondary)', fontSize: 13 }}>
            No domain observations recorded yet. Scan a URL or load demonstration fixtures from Settings or Dashboard.
          </div>
        ) : (
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            {timelines.map((tl) => (
              <button
                key={tl.domain}
                type="button"
                className={`btn btn-sm ${tl.domain === selectedDomain ? 'btn-primary' : ''}`}
                onClick={() => setSelectedDomain(tl.domain)}
              >
                <span className="mono">{tl.domain}</span>
                <span className="badge">{tl.totalObservations}</span>
              </button>
            ))}
          </div>
        )}
      </div>

      {currentTimeline && <ThreatTimelineView timeline={currentTimeline} />}
    </div>
  );
}
