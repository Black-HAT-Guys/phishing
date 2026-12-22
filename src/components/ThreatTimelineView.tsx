import { Clock, ArrowRight, History, Activity } from 'lucide-react';
import type { DomainTimeline } from '../types';

export function ThreatTimelineView({ timeline }: { timeline: DomainTimeline }) {
  if (!timeline || timeline.observations.length === 0) {
    return (
      <div className="card">
        <div className="card-header">
          <h3 className="card-title">
            <Clock size={16} color="var(--green-muted)" />
            Threat Intelligence Timeline
          </h3>
        </div>
        <p className="card-subtitle">No recorded observations for this domain yet.</p>
      </div>
    );
  }

  return (
    <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="card-header" style={{ marginBottom: 0 }}>
        <div>
          <h3 className="card-title">
            <Clock size={16} color="var(--green-muted)" />
            Threat Intelligence Timeline — <span className="mono">{timeline.domain}</span>
          </h3>
          <p className="card-subtitle">
            {timeline.totalObservations} stored observation(s). Changes are reported strictly from stored scan comparisons.
          </p>
        </div>
        <span className="badge">
          {timeline.changesSummary.length} detected change(s)
        </span>
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        {timeline.observations.map((obs) => (
          <div
            key={obs.id}
            className="card-elevated"
            style={{
              borderLeft: `3px solid ${
                obs.observationKind === 'latest_recorded' ? 'var(--green-muted)' : 'var(--border-color)'
              }`,
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                {obs.observationKind === 'latest_recorded' ? (
                  <Activity size={14} color="var(--green-muted)" />
                ) : (
                  <History size={14} color="var(--text-secondary)" />
                )}
                <span className="badge">
                  {obs.observationKind === 'latest_recorded' ? 'Latest Recorded Observation' : 'Historical Observation'}
                </span>
                {obs.isDemo && <span className="badge badge-demo">Demo Fixture</span>}
                <span className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                  {new Date(obs.observedAt).toLocaleString()}
                </span>
              </div>
              <span className="badge mono">Risk: {obs.riskScore}/100</span>
            </div>

            <div className="grid-3" style={{ gap: 10, fontSize: 12.5 }}>
              <div>
                <div style={{ color: 'var(--text-secondary)', fontSize: 11 }}>DNS A / AAAA</div>
                <div className="mono" style={{ marginTop: 2 }}>
                  {[...obs.aRecords, ...obs.aaaaRecords].join(', ') || 'None'}
                </div>
              </div>
              <div>
                <div style={{ color: 'var(--text-secondary)', fontSize: 11 }}>ASN & Hosting</div>
                <div className="mono" style={{ marginTop: 2 }}>
                  {obs.asn || 'Unknown'} · {obs.hostingProvider || 'Unknown'}
                </div>
              </div>
              <div>
                <div style={{ color: 'var(--text-secondary)', fontSize: 11 }}>Reputation (Domain / IP)</div>
                <div className="mono" style={{ marginTop: 2 }}>
                  {obs.domainReputation} / {obs.ipReputation}
                </div>
              </div>
            </div>

            {obs.hasChanges && (
              <div
                style={{
                  borderTop: '1px solid var(--border-color)',
                  paddingTop: 8,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                }}
              >
                <div style={{ fontSize: 11.5, fontWeight: 600, color: 'var(--green-muted)' }}>
                  Observed Changes From Previous Scan:
                </div>
                {obs.changesFromPrevious.map((chg, idx) => (
                  <div
                    key={idx}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 8,
                      fontSize: 12,
                      flexWrap: 'wrap',
                    }}
                  >
                    <span style={{ color: 'var(--text-primary)', fontWeight: 500 }}>{chg.field}:</span>
                    <span className="mono" style={{ color: 'var(--text-secondary)' }}>{chg.previous}</span>
                    <ArrowRight size={12} color="var(--green-muted)" />
                    <span className="mono" style={{ color: 'var(--text-primary)' }}>{chg.current}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
