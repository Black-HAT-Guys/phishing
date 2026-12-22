import { AlertTriangle, CheckCircle2, HelpCircle, ShieldAlert } from 'lucide-react';
import type { ExplainableResult } from '../types';
import { RiskBadge } from './RiskBadge';

export function ExplainablePanel({ result }: { result: ExplainableResult }) {
  const barColor =
    result.riskLevel === 'high'
      ? 'var(--risk-high-text)'
      : result.riskLevel === 'suspicious'
      ? 'var(--risk-med-text)'
      : 'var(--green-muted)';

  return (
    <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="card-header" style={{ marginBottom: 0 }}>
        <div>
          <h3 className="card-title">
            <ShieldAlert size={16} color="var(--green-muted)" />
            Explainable Phishing Detection
          </h3>
          <p className="card-subtitle">
            {result.triggeredCount} of {result.totalIndicators} evaluated indicators triggered
          </p>
        </div>
        <RiskBadge level={result.riskLevel} score={result.riskScore} />
      </div>

      {/* Visual Risk Breakdown */}
      <div className="card-elevated" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 13 }}>
          <span style={{ color: 'var(--text-secondary)' }}>Heuristic Risk Score Breakdown</span>
          <span className="mono" style={{ fontWeight: 600 }}>{result.riskScore} / 100</span>
        </div>
        <div className="progress-track">
          <div
            className="progress-fill"
            style={{ width: `${result.riskScore}%`, backgroundColor: barColor }}
          />
        </div>
        <div style={{ fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.45 }}>
          {result.heuristicDisclaimer}
        </div>
      </div>

      {/* Indicator List */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        {result.indicators.map((ind) => {
          const isTriggered = ind.status === 'triggered';
          const isUnavailable = ind.status === 'unavailable';
          return (
            <div
              key={ind.id}
              className="card-elevated"
              style={{
                borderColor: isTriggered
                  ? 'var(--risk-high-border)'
                  : isUnavailable
                  ? 'var(--border-color)'
                  : 'rgba(49, 92, 67, 0.5)',
                display: 'flex',
                flexDirection: 'column',
                gap: 8,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  {isTriggered ? (
                    <AlertTriangle size={15} color="var(--risk-high-text)" />
                  ) : isUnavailable ? (
                    <HelpCircle size={15} color="var(--text-secondary)" />
                  ) : (
                    <CheckCircle2 size={15} color="var(--green-muted)" />
                  )}
                  <span style={{ fontWeight: 600, fontSize: 13.5 }}>{ind.name}</span>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span
                    className={`badge ${
                      isTriggered ? 'badge-high' : isUnavailable ? '' : 'badge-low'
                    }`}
                  >
                    {isTriggered ? 'Triggered' : isUnavailable ? 'Data Unavailable' : 'Clear'}
                  </span>
                  <span className="badge mono">
                    +{ind.riskContribution} / {ind.maxContribution} pts
                  </span>
                  <span className="badge">
                    Confidence: {ind.confidence}
                  </span>
                </div>
              </div>

              <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.5 }}>
                {ind.explanation}
              </p>

              {ind.evidence && ind.evidence.length > 0 && (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {ind.evidence.map((ev, idx) => (
                    <span
                      key={idx}
                      className="mono"
                      style={{
                        fontSize: 11.5,
                        padding: '3px 8px',
                        borderRadius: 4,
                        background: 'var(--bg-main)',
                        border: '1px solid var(--border-color)',
                        color: 'var(--text-secondary)',
                      }}
                    >
                      {ev}
                    </span>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
