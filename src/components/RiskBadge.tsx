import type { RiskLevel } from '../types';

export function RiskBadge({ level, score }: { level: RiskLevel; score?: number }) {
  const label =
    level === 'high' ? 'High Risk' : level === 'suspicious' ? 'Suspicious' : 'Low Suspicion';
  const cls =
    level === 'high' ? 'badge badge-high' : level === 'suspicious' ? 'badge badge-suspicious' : 'badge badge-low';

  return (
    <span className={cls}>
      <span>{label}</span>
      {typeof score === 'number' && <span className="mono">({score})</span>}
    </span>
  );
}
