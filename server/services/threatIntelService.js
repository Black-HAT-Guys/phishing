import { getSetting } from '../db.js';

async function fetchWithTimeout(url, options = {}, timeoutMs = 5000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function queryVirusTotalDomain(domain, apiKey, timeoutMs) {
  if (!apiKey) {
    return {
      provider: 'VirusTotal',
      target: domain,
      available: false,
      status: 'not_configured',
      maliciousCount: null,
      suspiciousCount: null,
      reputation: 'unavailable',
      summary: 'VirusTotal API key not configured in Settings.',
    };
  }

  try {
    const res = await fetchWithTimeout(
      `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}`,
      { headers: { 'x-apikey': apiKey, Accept: 'application/json' } },
      timeoutMs
    );
    if (!res.ok) {
      return {
        provider: 'VirusTotal',
        target: domain,
        available: false,
        status: `http_${res.status}`,
        maliciousCount: null,
        suspiciousCount: null,
        reputation: 'unavailable',
        summary: `VirusTotal returned HTTP ${res.status}.`,
      };
    }
    const json = await res.json();
    const stats = json?.data?.attributes?.last_analysis_stats || {};
    const malicious = stats.malicious || 0;
    const suspicious = stats.suspicious || 0;
    const reputation = malicious > 0 ? 'malicious' : suspicious > 0 ? 'suspicious' : 'clean';
    return {
      provider: 'VirusTotal',
      target: domain,
      available: true,
      status: 'ok',
      maliciousCount: malicious,
      suspiciousCount: suspicious,
      harmlessCount: stats.harmless || 0,
      reputation,
      summary: `${malicious} malicious, ${suspicious} suspicious vendor detections.`,
    };
  } catch (err) {
    return {
      provider: 'VirusTotal',
      target: domain,
      available: false,
      status: 'timeout_or_network_error',
      maliciousCount: null,
      suspiciousCount: null,
      reputation: 'unavailable',
      summary: `VirusTotal query failed: ${err.name === 'AbortError' ? 'timeout' : 'network error'}.`,
    };
  }
}

async function queryAbuseIpDb(ips, apiKey, timeoutMs) {
  if (!apiKey) {
    return {
      provider: 'AbuseIPDB',
      target: ips[0] || null,
      available: false,
      status: 'not_configured',
      abuseConfidenceScore: null,
      reputation: 'unavailable',
      summary: 'AbuseIPDB API key not configured in Settings.',
    };
  }
  if (!ips || ips.length === 0) {
    return {
      provider: 'AbuseIPDB',
      target: null,
      available: false,
      status: 'no_ip_resolved',
      abuseConfidenceScore: null,
      reputation: 'unavailable',
      summary: 'No public IP address resolved for AbuseIPDB lookup.',
    };
  }

  const targetIp = ips[0];
  try {
    const res = await fetchWithTimeout(
      `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(targetIp)}&maxAgeInDays=90`,
      { headers: { Key: apiKey, Accept: 'application/json' } },
      timeoutMs
    );
    if (!res.ok) {
      return {
        provider: 'AbuseIPDB',
        target: targetIp,
        available: false,
        status: `http_${res.status}`,
        abuseConfidenceScore: null,
        reputation: 'unavailable',
        summary: `AbuseIPDB returned HTTP ${res.status}.`,
      };
    }
    const json = await res.json();
    const score = json?.data?.abuseConfidenceScore ?? 0;
    const reports = json?.data?.totalReports ?? 0;
    const reputation = score >= 50 ? 'malicious' : score >= 15 ? 'suspicious' : 'clean';
    return {
      provider: 'AbuseIPDB',
      target: targetIp,
      available: true,
      status: 'ok',
      abuseConfidenceScore: score,
      totalReports: reports,
      reputation,
      summary: `Abuse confidence ${score}% across ${reports} reports.`,
    };
  } catch (err) {
    return {
      provider: 'AbuseIPDB',
      target: targetIp,
      available: false,
      status: 'timeout_or_network_error',
      abuseConfidenceScore: null,
      reputation: 'unavailable',
      summary: `AbuseIPDB query failed: ${err.name === 'AbortError' ? 'timeout' : 'network error'}.`,
    };
  }
}

async function querySafeBrowsing(url, apiKey, timeoutMs) {
  if (!apiKey) {
    return {
      provider: 'Google Safe Browsing',
      target: url,
      available: false,
      status: 'not_configured',
      matches: [],
      reputation: 'unavailable',
      summary: 'Google Safe Browsing API key not configured in Settings.',
    };
  }

  try {
    const res = await fetchWithTimeout(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: { clientId: 'phishguard', clientVersion: '2.0.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url }],
          },
        }),
      },
      timeoutMs
    );
    if (!res.ok) {
      return {
        provider: 'Google Safe Browsing',
        target: url,
        available: false,
        status: `http_${res.status}`,
        matches: [],
        reputation: 'unavailable',
        summary: `Safe Browsing returned HTTP ${res.status}.`,
      };
    }
    const json = await res.json();
    const matches = json.matches || [];
    const reputation = matches.length > 0 ? 'malicious' : 'clean';
    return {
      provider: 'Google Safe Browsing',
      target: url,
      available: true,
      status: 'ok',
      matches: matches.map((m) => m.threatType),
      reputation,
      summary:
        matches.length > 0
          ? `Flagged for: ${matches.map((m) => m.threatType).join(', ')}`
          : 'No threat matches found.',
    };
  } catch (err) {
    return {
      provider: 'Google Safe Browsing',
      target: url,
      available: false,
      status: 'timeout_or_network_error',
      matches: [],
      reputation: 'unavailable',
      summary: `Safe Browsing query failed: ${err.name === 'AbortError' ? 'timeout' : 'network error'}.`,
    };
  }
}

export async function queryThreatIntelligence({ url, domain, ips, timeoutMs = 5000 }) {
  const vtKey = getSetting('virustotal_api_key') || process.env.VIRUSTOTAL_API_KEY || '';
  const abuseKey = getSetting('abuseipdb_api_key') || process.env.ABUSEIPDB_API_KEY || '';
  const sbKey = getSetting('safe_browsing_api_key') || process.env.SAFE_BROWSING_API_KEY || '';

  const [virustotal, abuseipdb, safebrowsing] = await Promise.all([
    queryVirusTotalDomain(domain, vtKey, timeoutMs),
    queryAbuseIpDb(ips, abuseKey, timeoutMs),
    querySafeBrowsing(url, sbKey, timeoutMs),
  ]);

  const providers = [virustotal, abuseipdb, safebrowsing];
  const configuredCount = providers.filter((p) => p.status !== 'not_configured').length;
  const availableCount = providers.filter((p) => p.available).length;

  const domainReputation =
    virustotal.reputation === 'malicious' || safebrowsing.reputation === 'malicious'
      ? 'malicious'
      : virustotal.reputation === 'suspicious'
      ? 'suspicious'
      : virustotal.available || safebrowsing.available
      ? 'clean'
      : 'unavailable';

  const ipReputation = abuseipdb.available ? abuseipdb.reputation : 'unavailable';

  return {
    providers,
    configuredCount,
    availableCount,
    domainReputation,
    ipReputation,
    summary:
      availableCount === 0
        ? 'No external threat intelligence feeds configured or reachable.'
        : `${availableCount}/${providers.length} feeds responded (Domain: ${domainReputation}, IP: ${ipReputation}).`,
  };
}
