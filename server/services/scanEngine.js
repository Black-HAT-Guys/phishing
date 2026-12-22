import crypto from 'node:crypto';
import { validateSubmittedUrl, validateRedirectDestination } from '../security/ssrf.js';
import { performSafeDnsLookup } from './dnsService.js';
import { retrieveIpIntelligence } from './ipIntelService.js';
import { queryThreatIntelligence } from './threatIntelService.js';
import { evaluateExplainableIndicators } from './explainableDetector.js';
import { buildRelationshipGraph } from './relationshipBuilder.js';
import { saveScanRecord, saveObservationRecord, getSetting } from '../db.js';
import { buildDomainTimeline } from './timelineService.js';

/**
 * Safely checks whether a URL returns an HTTP redirect WITHOUT following it
 * and WITHOUT opening it in a browser. Only runs if DNS resolved to public IPs.
 */
async function inspectRedirectSafely(normalizedUrl, dnsResult, timeoutMs = 3000) {
  if (dnsResult.dnsRebindingBlocked || (dnsResult.aRecords.length === 0 && dnsResult.aaaaRecords.length === 0)) {
    return {
      checked: false,
      redirected: false,
      destination: null,
      destinationSafe: null,
      note: 'Skipped HTTP redirect probe (no public IP or blocked by SSRF/DNS rebinding guard).',
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(normalizedUrl, {
      method: 'HEAD',
      redirect: 'manual',
      signal: controller.signal,
      headers: { 'User-Agent': 'PhishGuard-Security-Scanner/2.0' },
    });
    const location = res.headers.get('location');
    if (res.status >= 300 && res.status < 400 && location) {
      let resolvedTarget;
      try {
        resolvedTarget = new URL(location, normalizedUrl).toString();
      } catch {
        resolvedTarget = location;
      }
      const validation = validateRedirectDestination(resolvedTarget);
      return {
        checked: true,
        statusCode: res.status,
        redirected: true,
        destination: resolvedTarget,
        destinationSafe: validation.safe,
        validationNote: validation.safe ? 'Redirect destination passed SSRF validation.' : validation.reason,
        note: 'Redirect inspected via HEAD without following.',
      };
    }
    return {
      checked: true,
      statusCode: res.status,
      redirected: false,
      destination: null,
      destinationSafe: true,
      note: `HTTP ${res.status} (no redirect).`,
    };
  } catch (err) {
    return {
      checked: false,
      redirected: false,
      destination: null,
      destinationSafe: null,
      note: `Redirect probe skipped or timed out (${err.name === 'AbortError' ? 'timeout' : 'unreachable'}).`,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function runSecurityScan(rawUrl, { checkRedirects = false } = {}) {
  // 1. Validate submitted URL & SSRF check
  const urlValidation = validateSubmittedUrl(rawUrl);
  if (!urlValidation.valid) {
    const error = new Error(urlValidation.error);
    error.statusCode = 400;
    throw error;
  }

  const { parsed, normalizedUrl, hostname, protocol } = urlValidation;
  const dnsTimeoutMs = Number(getSetting('dns_timeout_ms')) || 4000;
  const apiTimeoutMs = Number(getSetting('api_timeout_ms')) || 5000;

  // 2-4. Parse URL components, normalize domain, perform safe DNS lookup
  const dnsResult = await performSafeDnsLookup(hostname, dnsTimeoutMs);
  const allPublicIps = [...dnsResult.aRecords, ...dnsResult.aaaaRecords];

  // 5 & 7. Retrieve IP intelligence & query configured threat intel APIs in parallel
  const [ipIntel, threatIntel, redirectInfo] = await Promise.all([
    retrieveIpIntelligence(allPublicIps, apiTimeoutMs),
    queryThreatIntelligence({
      url: normalizedUrl,
      domain: dnsResult.submittedDomain,
      ips: allPublicIps,
      timeoutMs: apiTimeoutMs,
    }),
    checkRedirects
      ? inspectRedirectSafely(normalizedUrl, dnsResult, 3000)
      : Promise.resolve({
          checked: false,
          redirected: false,
          destination: null,
          destinationSafe: null,
          note: 'Suspicious URLs are never automatically opened.',
        }),
  ]);

  // 6 & 8. Analyze phishing indicators & calculate explainable risk score
  const indicators = evaluateExplainableIndicators({
    parsedUrl: parsed,
    dnsResult,
    ipIntel,
    threatIntel,
  });

  // Build Domain-IP Relationship Graph strictly from observed DNS & IP intel
  const relationshipGraph = buildRelationshipGraph({
    submittedDomain: dnsResult.submittedDomain,
    dnsResult,
    ipIntel,
  });

  const scanId = crypto.randomUUID();
  const createdAt = new Date().toISOString();

  const scanRecord = {
    id: scanId,
    url: rawUrl.trim(),
    normalizedUrl,
    submittedDomain: dnsResult.submittedDomain,
    rootDomain: dnsResult.rootDomain,
    subdomains: dnsResult.subdomains,
    protocol,
    riskScore: indicators.riskScore,
    riskLevel: indicators.riskLevel,
    isDemo: false,
    dns: dnsResult,
    ipIntel,
    indicators,
    threatIntel,
    relationshipGraph,
    redirectInfo,
    createdAt,
  };

  // 9. Persist scan and historical observation
  saveScanRecord(scanRecord);

  const primaryIp = ipIntel.find((i) => i.dataAvailable) || ipIntel[0] || null;
  saveObservationRecord({
    id: crypto.randomUUID(),
    scanId,
    domain: dnsResult.submittedDomain,
    aRecords: dnsResult.aRecords,
    aaaaRecords: dnsResult.aaaaRecords,
    ips: allPublicIps,
    asn: primaryIp?.asn || null,
    hostingProvider: primaryIp?.hostingProvider || null,
    domainReputation: threatIntel.domainReputation,
    ipReputation: threatIntel.ipReputation,
    threatIntelSummary: threatIntel.summary,
    riskScore: indicators.riskScore,
    isDemo: false,
    observedAt: createdAt,
  });

  const timeline = buildDomainTimeline(dnsResult.submittedDomain);

  return {
    ...scanRecord,
    timeline,
  };
}
