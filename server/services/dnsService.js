import dns from 'node:dns/promises';
import net from 'node:net';
import { isPrivateOrReservedIP } from '../security/ssrf.js';

const MULTI_PART_TLDS = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au',
  'co.jp', 'ne.jp', 'or.jp', 'com.br', 'com.cn', 'co.in', 'org.in',
  'co.nz', 'co.za', 'com.mx', 'com.sg', 'com.tr', 'co.kr',
]);

export function parseDomainHierarchy(hostname) {
  const clean = hostname.toLowerCase().replace(/\.$/, '');
  if (net.isIP(clean)) {
    return {
      submittedDomain: clean,
      rootDomain: clean,
      subdomains: [],
      tld: null,
      isIpAddress: true,
    };
  }

  const labels = clean.split('.').filter(Boolean);
  if (labels.length <= 2) {
    return {
      submittedDomain: clean,
      rootDomain: clean,
      subdomains: [],
      tld: labels.length === 2 ? labels[1] : null,
      isIpAddress: false,
    };
  }

  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  const rootLabelCount = MULTI_PART_TLDS.has(lastTwo) && labels.length >= 3 ? 3 : 2;
  const rootDomain = labels.slice(-rootLabelCount).join('.');
  const subLabels = labels.slice(0, labels.length - rootLabelCount);
  const subdomains = subLabels.length > 0 ? [clean] : [];
  const tld = MULTI_PART_TLDS.has(lastTwo) ? lastTwo : labels[labels.length - 1];

  return {
    submittedDomain: clean,
    rootDomain,
    subdomains,
    subLabels,
    tld,
    isIpAddress: false,
  };
}

function withTimeout(promise, ms, fallback) {
  return Promise.race([
    promise,
    new Promise((resolve) => setTimeout(() => resolve(fallback), ms)),
  ]);
}

async function safeRecordLookup(fn, timeoutMs) {
  try {
    const res = await withTimeout(fn(), timeoutMs, null);
    return res ?? [];
  } catch {
    return [];
  }
}

export async function performSafeDnsLookup(hostname, timeoutMs = 4000) {
  const hierarchy = parseDomainHierarchy(hostname);

  if (hierarchy.isIpAddress) {
    const version = net.isIP(hostname);
    return {
      ...hierarchy,
      aRecords: version === 4 ? [hostname] : [],
      aaaaRecords: version === 6 ? [hostname] : [],
      mxRecords: [],
      nsRecords: [],
      txtRecords: [],
      cnameRecords: [],
      blockedPrivateIps: [],
      dnsRebindingBlocked: false,
      lookupStatus: 'ip_literal',
    };
  }

  const [rawA, rawAAAA, rawMX, rawNS, rawTXT, rawCNAME] = await Promise.all([
    safeRecordLookup(() => dns.resolve4(hostname), timeoutMs),
    safeRecordLookup(() => dns.resolve6(hostname), timeoutMs),
    safeRecordLookup(() => dns.resolveMx(hostname), timeoutMs),
    safeRecordLookup(() => dns.resolveNs(hostname), timeoutMs),
    safeRecordLookup(() => dns.resolveTxt(hostname), timeoutMs),
    safeRecordLookup(() => dns.resolveCname(hostname), timeoutMs),
  ]);

  const allResolved = [...rawA, ...rawAAAA];
  const blockedPrivateIps = allResolved.filter((ip) => isPrivateOrReservedIP(ip));
  const aRecords = rawA.filter((ip) => !isPrivateOrReservedIP(ip));
  const aaaaRecords = rawAAAA.filter((ip) => !isPrivateOrReservedIP(ip));

  const mxRecords = rawMX.map((m) => `${m.exchange} (pri ${m.priority})`);
  const txtRecords = rawTXT.map((chunks) => chunks.join(''));

  return {
    ...hierarchy,
    aRecords,
    aaaaRecords,
    mxRecords,
    nsRecords: rawNS,
    txtRecords,
    cnameRecords: rawCNAME,
    blockedPrivateIps,
    dnsRebindingBlocked: blockedPrivateIps.length > 0,
    lookupStatus:
      aRecords.length > 0 || aaaaRecords.length > 0 || rawNS.length > 0
        ? 'resolved'
        : blockedPrivateIps.length > 0
        ? 'blocked_private_ip'
        : 'unresolved',
  };
}
