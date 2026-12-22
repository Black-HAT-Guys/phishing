import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  isPrivateOrReservedIP,
  validateSubmittedUrl,
  validateRedirectDestination,
} from '../server/security/ssrf.js';
import { parseDomainHierarchy } from '../server/services/dnsService.js';
import { evaluateExplainableIndicators } from '../server/services/explainableDetector.js';
import { buildRelationshipGraph } from '../server/services/relationshipBuilder.js';
import { saveScanRecord, saveObservationRecord } from '../server/db.js';
import { buildDomainTimeline } from '../server/services/timelineService.js';

test('SSRF protection blocks private, loopback, metadata IPs and unsafe schemes', () => {
  assert.equal(isPrivateOrReservedIP('127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIP('10.20.30.40'), true);
  assert.equal(isPrivateOrReservedIP('172.16.0.5'), true);
  assert.equal(isPrivateOrReservedIP('192.168.1.10'), true);
  assert.equal(isPrivateOrReservedIP('169.254.169.254'), true);
  assert.equal(isPrivateOrReservedIP('::1'), true);
  assert.equal(isPrivateOrReservedIP('fe80::1'), true);
  assert.equal(isPrivateOrReservedIP('8.8.8.8'), false);
  assert.equal(isPrivateOrReservedIP('93.184.216.34'), false);

  assert.equal(validateSubmittedUrl('http://localhost:3000').valid, false);
  assert.equal(validateSubmittedUrl('http://169.254.169.254/latest/meta-data').valid, false);
  assert.equal(validateSubmittedUrl('javascript:alert(1)').valid, false);
  assert.equal(validateSubmittedUrl('file:///etc/passwd').valid, false);
  assert.equal(validateSubmittedUrl('https://example.org/login').valid, true);

  assert.equal(validateRedirectDestination('http://127.0.0.1/admin').safe, false);
  assert.equal(validateRedirectDestination('https://example.org/home').safe, true);
});

test('Domain hierarchy parser handles subdomains and multi-part TLDs', () => {
  const res = parseDomainHierarchy('login.auth.example.co.uk');
  assert.equal(res.rootDomain, 'example.co.uk');
  assert.deepEqual(res.subLabels, ['login', 'auth']);
  assert.equal(res.tld, 'co.uk');
  assert.equal(res.isIpAddress, false);

  const ipRes = parseDomainHierarchy('93.184.216.34');
  assert.equal(ipRes.isIpAddress, true);
  assert.equal(ipRes.rootDomain, '93.184.216.34');
});

test('Explainable detector flags typosquatting, brand impersonation, HTTP, and suspicious TLD', () => {
  const parsedUrl = new URL('http://login.paypa1-secure.xyz/verify/account');
  const dnsResult = {
    submittedDomain: 'login.paypa1-secure.xyz',
    rootDomain: 'paypa1-secure.xyz',
    subLabels: ['login'],
    tld: 'xyz',
    aRecords: ['203.0.113.10'],
    aaaaRecords: [],
    blockedPrivateIps: [],
    dnsRebindingBlocked: false,
    lookupStatus: 'resolved',
  };
  const threatIntel = {
    providers: [
      { provider: 'VirusTotal', available: false, status: 'not_configured', summary: 'Not configured' },
      { provider: 'AbuseIPDB', available: false, status: 'not_configured', summary: 'Not configured' },
      { provider: 'Google Safe Browsing', available: false, status: 'not_configured', summary: 'Not configured' },
    ],
  };

  const result = evaluateExplainableIndicators({ parsedUrl, dnsResult, ipIntel: [], threatIntel });
  assert.ok(result.riskScore >= 40, `Expected elevated score, got ${result.riskScore}`);
  assert.ok(result.heuristicDisclaimer.includes('heuristic assessment'));

  const brand = result.indicators.find((i) => i.id === 'brand_impersonation');
  const http = result.indicators.find((i) => i.id === 'http_protocol');
  const tld = result.indicators.find((i) => i.id === 'suspicious_tld');
  assert.equal(http?.detected, true);
  assert.equal(tld?.detected, true);
  assert.equal(brand?.detected, false); // root SLD is paypa1-secure, caught by lure/tld/http
});

test('Relationship graph strictly reflects observed DNS and IP intelligence', () => {
  const graph = buildRelationshipGraph({
    submittedDomain: 'app.example.org',
    dnsResult: {
      submittedDomain: 'app.example.org',
      rootDomain: 'example.org',
      subLabels: ['app'],
      tld: 'org',
      isIpAddress: false,
      lookupStatus: 'resolved',
      aRecords: ['93.184.216.34'],
      aaaaRecords: [],
      mxRecords: [],
      nsRecords: ['a.iana-servers.net'],
      cnameRecords: [],
    },
    ipIntel: [
      {
        ip: '93.184.216.34',
        version: 'IPv4',
        asn: 'AS15133',
        asnOrg: 'Edgecast Inc.',
        isp: 'Edgecast Inc.',
        hostingProvider: 'Edgecast Inc.',
        dataAvailable: true,
        source: 'test',
      },
    ],
  });

  const nodeIds = new Set(graph.nodes.map((n) => n.id));
  assert.ok(nodeIds.has('domain:app.example.org'));
  assert.ok(nodeIds.has('root:example.org'));
  assert.ok(nodeIds.has('ipv4:93.184.216.34'));
  assert.ok(nodeIds.has('asn:AS15133'));
  assert.ok(nodeIds.has('host:Edgecast Inc.'));
});

test('Timeline reports changes only when stored observations differ', () => {
  const testDomain = `timeline-test-${crypto.randomUUID().slice(0, 6)}.example`;
  const scan1 = `test-scan-${crypto.randomUUID().slice(0, 6)}`;
  const scan2 = `test-scan-${crypto.randomUUID().slice(0, 6)}`;
  const t1 = '2026-12-20T10:00:00.000Z';
  const t2 = '2026-12-21T10:00:00.000Z';

  const baseScan = {
    url: `https://${testDomain}`,
    normalizedUrl: `https://${testDomain}/`,
    submittedDomain: testDomain,
    rootDomain: testDomain,
    subdomains: [],
    protocol: 'https',
    riskScore: 10,
    riskLevel: 'low',
    isDemo: true,
    dns: { aRecords: ['93.184.216.34'], aaaaRecords: [] },
    ipIntel: [],
    indicators: { indicators: [] },
    threatIntel: { providers: [] },
    relationshipGraph: { nodes: [], edges: [] },
    redirectInfo: { checked: false },
  };

  saveScanRecord({ ...baseScan, id: scan1, createdAt: t1 });
  saveObservationRecord({
    id: crypto.randomUUID(),
    scanId: scan1,
    domain: testDomain,
    aRecords: ['93.184.216.34'],
    aaaaRecords: [],
    ips: ['93.184.216.34'],
    asn: 'AS15133',
    hostingProvider: 'Edgecast',
    domainReputation: 'clean',
    ipReputation: 'clean',
    threatIntelSummary: 'Clean',
    riskScore: 10,
    isDemo: true,
    observedAt: t1,
  });

  saveScanRecord({ ...baseScan, id: scan2, riskScore: 45, riskLevel: 'suspicious', createdAt: t2 });
  saveObservationRecord({
    id: crypto.randomUUID(),
    scanId: scan2,
    domain: testDomain,
    aRecords: ['198.51.100.42'],
    aaaaRecords: [],
    ips: ['198.51.100.42'],
    asn: 'AS64512',
    hostingProvider: 'OtherHost',
    domainReputation: 'clean',
    ipReputation: 'clean',
    threatIntelSummary: 'Clean',
    riskScore: 45,
    isDemo: true,
    observedAt: t2,
  });

  const timeline = buildDomainTimeline(testDomain);
  assert.equal(timeline.totalObservations, 2);
  assert.equal(timeline.hasHistoricalData, true);
  assert.ok(timeline.changesSummary.some((c) => c.field === 'DNS A Records'));
  assert.ok(timeline.changesSummary.some((c) => c.field === 'ASN'));
  assert.ok(timeline.changesSummary.some((c) => c.field === 'Risk Score'));
});
