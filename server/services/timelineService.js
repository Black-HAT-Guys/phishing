import { getObservationsByDomain } from '../db.js';

function arraysEqual(a = [], b = []) {
  const sa = [...new Set(a)].sort();
  const sb = [...new Set(b)].sort();
  if (sa.length !== sb.length) return false;
  return sa.every((v, i) => v === sb[i]);
}

/**
 * Builds a chronological threat intelligence timeline for a domain.
 * Strictly compares stored observations and never claims a change unless
 * consecutive stored records demonstrate it.
 */
export function buildDomainTimeline(domain) {
  const observations = getObservationsByDomain(domain);
  if (observations.length === 0) {
    return {
      domain,
      totalObservations: 0,
      hasHistoricalData: false,
      observations: [],
      changesSummary: [],
    };
  }

  const enriched = observations.map((obs, idx) => {
    const isLatest = idx === observations.length - 1;
    const prev = idx > 0 ? observations[idx - 1] : null;
    const changes = [];

    if (prev) {
      if (!arraysEqual(prev.aRecords, obs.aRecords)) {
        changes.push({
          field: 'DNS A Records',
          previous: prev.aRecords.length ? prev.aRecords.join(', ') : 'None',
          current: obs.aRecords.length ? obs.aRecords.join(', ') : 'None',
        });
      }
      if (!arraysEqual(prev.aaaaRecords, obs.aaaaRecords)) {
        changes.push({
          field: 'DNS AAAA Records',
          previous: prev.aaaaRecords.length ? prev.aaaaRecords.join(', ') : 'None',
          current: obs.aaaaRecords.length ? obs.aaaaRecords.join(', ') : 'None',
        });
      }
      if (!arraysEqual(prev.ips, obs.ips)) {
        changes.push({
          field: 'Resolved IP Addresses',
          previous: prev.ips.length ? prev.ips.join(', ') : 'None',
          current: obs.ips.length ? obs.ips.join(', ') : 'None',
        });
      }
      if ((prev.asn || 'Unknown') !== (obs.asn || 'Unknown')) {
        changes.push({
          field: 'ASN',
          previous: prev.asn || 'Unknown',
          current: obs.asn || 'Unknown',
        });
      }
      if ((prev.hostingProvider || 'Unknown') !== (obs.hostingProvider || 'Unknown')) {
        changes.push({
          field: 'Hosting Provider',
          previous: prev.hostingProvider || 'Unknown',
          current: obs.hostingProvider || 'Unknown',
        });
      }
      if (prev.domainReputation !== obs.domainReputation) {
        changes.push({
          field: 'Domain Reputation',
          previous: prev.domainReputation,
          current: obs.domainReputation,
        });
      }
      if (prev.ipReputation !== obs.ipReputation) {
        changes.push({
          field: 'IP Reputation',
          previous: prev.ipReputation,
          current: obs.ipReputation,
        });
      }
      if (prev.threatIntelSummary !== obs.threatIntelSummary) {
        changes.push({
          field: 'Threat Intelligence',
          previous: prev.threatIntelSummary,
          current: obs.threatIntelSummary,
        });
      }
      if (prev.riskScore !== obs.riskScore) {
        changes.push({
          field: 'Risk Score',
          previous: `${prev.riskScore}/100`,
          current: `${obs.riskScore}/100`,
        });
      }
    }

    return {
      ...obs,
      observationKind: isLatest ? 'latest_recorded' : 'historical',
      changesFromPrevious: changes,
      hasChanges: changes.length > 0,
    };
  });

  const allChanges = enriched.flatMap((e) =>
    e.changesFromPrevious.map((c) => ({ ...c, observedAt: e.observedAt, scanId: e.scanId }))
  );

  return {
    domain,
    totalObservations: enriched.length,
    hasHistoricalData: enriched.length > 1,
    observations: enriched.reverse(), // newest first for display
    changesSummary: allChanges,
  };
}
