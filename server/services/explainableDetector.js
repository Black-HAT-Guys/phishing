import net from 'node:net';

const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'xyz', 'top', 'click', 'link', 'gq', 'tk', 'ml', 'cf', 'ga',
  'work', 'party', 'racing', 'loan', 'download', 'stream', 'bid', 'win',
  'support', 'review', 'country', 'kim', 'cricket', 'science', 'rest', 'bar',
]);

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'adf.ly', 'bit.do', 'mcaf.ee', 'su.pr', 'rebrand.ly', 'cutt.ly', 'shorturl.at',
  'rb.gy', 'tiny.cc', 'v.gd', 'lnkd.in',
]);

const PROTECTED_BRANDS = [
  { brand: 'paypal', official: ['paypal.com', 'paypal.me'] },
  { brand: 'microsoft', official: ['microsoft.com', 'live.com', 'office.com', 'outlook.com', 'microsoftonline.com'] },
  { brand: 'google', official: ['google.com', 'gmail.com', 'accounts.google.com', 'googleapis.com'] },
  { brand: 'apple', official: ['apple.com', 'icloud.com'] },
  { brand: 'amazon', official: ['amazon.com', 'amazon.co.uk', 'aws.amazon.com'] },
  { brand: 'netflix', official: ['netflix.com'] },
  { brand: 'facebook', official: ['facebook.com', 'fb.com', 'meta.com'] },
  { brand: 'instagram', official: ['instagram.com'] },
  { brand: 'linkedin', official: ['linkedin.com'] },
  { brand: 'chase', official: ['chase.com'] },
  { brand: 'wellsfargo', official: ['wellsfargo.com'] },
  { brand: 'bankofamerica', official: ['bankofamerica.com'] },
  { brand: 'coinbase', official: ['coinbase.com'] },
  { brand: 'binance', official: ['binance.com'] },
  { brand: 'dhl', official: ['dhl.com'] },
  { brand: 'fedex', official: ['fedex.com'] },
  { brand: 'usps', official: ['usps.com'] },
  { brand: 'dropbox', official: ['dropbox.com'] },
  { brand: 'github', official: ['github.com'] },
  { brand: 'cloudflare', official: ['cloudflare.com'] },
];

const PHISHING_PATH_TOKENS = [
  'login', 'signin', 'verify', 'verification', 'secure', 'account', 'update',
  'confirm', 'suspend', 'locked', 'wallet', 'password', 'billing', 'invoice', 'auth',
];

function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function normalizeHomoglyphs(str) {
  return str
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/@/g, 'a')
    .replace(/rn/g, 'm');
}

export function evaluateExplainableIndicators({ parsedUrl, dnsResult, ipIntel, threatIntel }) {
  const hostname = parsedUrl.hostname.toLowerCase();
  const rootDomain = dnsResult.rootDomain || hostname;
  const rootSld = rootDomain.split('.')[0] || '';
  const subLabels = dnsResult.subLabels || [];
  const tld = dnsResult.tld || '';
  const fullPathAndQuery = `${parsedUrl.pathname}${parsedUrl.search}`.toLowerCase();

  const indicators = [];

  // 1. IP-based hostname
  const isIpHost = net.isIP(hostname) !== 0;
  indicators.push({
    id: 'ip_hostname',
    name: 'IP-based hostname',
    detected: isIpHost,
    status: isIpHost ? 'triggered' : 'clear',
    explanation: isIpHost
      ? 'The URL uses a raw IP address instead of a registered domain name, a common technique to evade domain-based blocklists.'
      : 'The URL uses a standard domain name rather than a raw IP literal.',
    riskContribution: isIpHost ? 22 : 0,
    maxContribution: 22,
    evidence: isIpHost ? [`Hostname is raw IP literal: ${hostname}`] : [`Hostname: ${hostname}`],
    confidence: 'high',
    dataAvailability: 'available',
  });

  // 2. Typosquatting
  let typoMatch = null;
  if (!isIpHost && rootSld.length >= 4) {
    const sldTokens = [rootSld, ...rootSld.split('-').filter((t) => t.length >= 4)];
    for (const token of sldTokens) {
      const deHomoglyphed = normalizeHomoglyphs(token);
      for (const entry of PROTECTED_BRANDS) {
        if (entry.official.includes(rootDomain)) continue;
        const distRaw = levenshtein(token, entry.brand);
        const distNorm = levenshtein(deHomoglyphed, entry.brand);
        if (
          (distRaw > 0 && distRaw <= 2) ||
          (distNorm <= 1 && token !== entry.brand) ||
          (deHomoglyphed === entry.brand && token !== entry.brand)
        ) {
          typoMatch = { brand: entry.brand, dist: Math.min(distRaw, distNorm), rootDomain };
          break;
        }
      }
      if (typoMatch) break;
    }
  }
  indicators.push({
    id: 'typosquatting',
    name: 'Typosquatting',
    detected: Boolean(typoMatch),
    status: typoMatch ? 'triggered' : 'clear',
    explanation: typoMatch
      ? `The root domain "${rootDomain}" closely resembles the protected brand "${typoMatch.brand}" (edit/homoglyph distance ${typoMatch.dist}).`
      : 'No close edit-distance or homoglyph similarity to monitored brand domains was detected.',
    riskContribution: typoMatch ? 24 : 0,
    maxContribution: 24,
    evidence: typoMatch
      ? [`Root domain "${typoMatch.rootDomain}" vs brand "${typoMatch.brand}" (distance: ${typoMatch.dist})`]
      : [`Evaluated root SLD "${rootSld}" against ${PROTECTED_BRANDS.length} protected brand signatures`],
    confidence: typoMatch ? 'high' : 'medium',
    dataAvailability: 'available',
  });

  // 3. Brand impersonation
  let brandImpersonation = null;
  if (!isIpHost) {
    const subAndPath = `${subLabels.join('.')} ${parsedUrl.pathname}`.toLowerCase();
    for (const entry of PROTECTED_BRANDS) {
      if (entry.official.includes(rootDomain)) continue;
      if (rootSld.includes(entry.brand) || subAndPath.includes(entry.brand)) {
        brandImpersonation = entry.brand;
        break;
      }
    }
  }
  indicators.push({
    id: 'brand_impersonation',
    name: 'Brand impersonation',
    detected: Boolean(brandImpersonation),
    status: brandImpersonation ? 'triggered' : 'clear',
    explanation: brandImpersonation
      ? `The brand keyword "${brandImpersonation}" appears in the URL while the root domain "${rootDomain}" is not an official domain for that brand.`
      : 'No unauthorized brand keywords were observed in the domain, subdomains, or URL path.',
    riskContribution: brandImpersonation ? 20 : 0,
    maxContribution: 20,
    evidence: brandImpersonation
      ? [`Keyword "${brandImpersonation}" found in "${parsedUrl.href}"`, `Unrelated root domain: ${rootDomain}`]
      : [`Root domain "${rootDomain}" showed no brand-keyword mismatch`],
    confidence: brandImpersonation ? 'high' : 'medium',
    dataAvailability: 'available',
  });

  // 4. Excessive subdomains
  const excessiveSubs = subLabels.length >= 3;
  indicators.push({
    id: 'excessive_subdomains',
    name: 'Excessive subdomains',
    detected: excessiveSubs,
    status: excessiveSubs ? 'triggered' : 'clear',
    explanation: excessiveSubs
      ? `Hostname contains ${subLabels.length} subdomain levels (${subLabels.join('.')}), often used to push the true root domain out of view in mobile/browser address bars.`
      : `Hostname has ${subLabels.length} subdomain level(s), which is within normal bounds.`,
    riskContribution: excessiveSubs ? 12 : 0,
    maxContribution: 12,
    evidence: [`Subdomain depth: ${subLabels.length}`, `Labels: ${subLabels.length ? subLabels.join(', ') : 'none'}`],
    confidence: 'high',
    dataAvailability: 'available',
  });

  // 5. Suspicious TLD
  const hasSuspiciousTld = Boolean(tld && SUSPICIOUS_TLDS.has(tld));
  indicators.push({
    id: 'suspicious_tld',
    name: 'Suspicious TLD',
    detected: hasSuspiciousTld,
    status: hasSuspiciousTld ? 'triggered' : 'clear',
    explanation: hasSuspiciousTld
      ? `Top-level domain ".${tld}" has a historically elevated abuse rate in phishing campaigns.`
      : tld
      ? `Top-level domain ".${tld}" is not on the high-abuse TLD watchlist.`
      : 'No TLD present (IP literal).',
    riskContribution: hasSuspiciousTld ? 10 : 0,
    maxContribution: 10,
    evidence: [tld ? `Observed TLD: .${tld}` : 'No TLD (IP address)'],
    confidence: 'medium',
    dataAvailability: 'available',
  });

  // 6. URL shortener
  const isShortener = URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(rootDomain);
  indicators.push({
    id: 'url_shortener',
    name: 'URL shortener',
    detected: isShortener,
    status: isShortener ? 'triggered' : 'clear',
    explanation: isShortener
      ? `Domain "${rootDomain}" is a known URL shortening service that obscures the final destination.`
      : 'Domain is not a recognized public URL shortening service.',
    riskContribution: isShortener ? 10 : 0,
    maxContribution: 10,
    evidence: [`Evaluated domain: ${rootDomain}`],
    confidence: 'high',
    dataAvailability: 'available',
  });

  // 7. HTTP protocol
  const isHttp = parsedUrl.protocol === 'http:';
  indicators.push({
    id: 'http_protocol',
    name: 'HTTP protocol (unencrypted)',
    detected: isHttp,
    status: isHttp ? 'triggered' : 'clear',
    explanation: isHttp
      ? 'The URL uses unencrypted HTTP rather than HTTPS, exposing credentials or session data in transit.'
      : 'The URL specifies HTTPS transport.',
    riskContribution: isHttp ? 10 : 0,
    maxContribution: 10,
    evidence: [`Protocol: ${parsedUrl.protocol.replace(':', '').toUpperCase()}`],
    confidence: 'high',
    dataAvailability: 'available',
  });

  // 8. Suspicious URL structure / credential lure tokens
  const matchedTokens = PHISHING_PATH_TOKENS.filter((t) => fullPathAndQuery.includes(t));
  const hasAtSymbol = parsedUrl.href.includes('@');
  const isLongUrl = parsedUrl.href.length > 100;
  const structureTriggered = hasAtSymbol || matchedTokens.length >= 2 || (isLongUrl && matchedTokens.length >= 1);
  const structurePoints = hasAtSymbol ? 14 : structureTriggered ? 8 : 0;
  indicators.push({
    id: 'suspicious_url_structure',
    name: 'Suspicious URL structure & lure tokens',
    detected: structureTriggered,
    status: structureTriggered ? 'triggered' : 'clear',
    explanation: structureTriggered
      ? 'URL contains credential-harvesting path keywords, obfuscation (@), or excessive length.'
      : 'URL path and query structure do not exhibit strong credential-lure patterns.',
    riskContribution: structurePoints,
    maxContribution: 14,
    evidence: [
      `URL length: ${parsedUrl.href.length} chars`,
      `Credential lure tokens: ${matchedTokens.length ? matchedTokens.join(', ') : 'none'}`,
      ...(hasAtSymbol ? ['Contains "@" userinfo obfuscation character'] : []),
    ],
    confidence: 'medium',
    dataAvailability: 'available',
  });

  // 9. Malicious IP reputation (from AbuseIPDB)
  const abuseProvider = threatIntel.providers.find((p) => p.provider === 'AbuseIPDB');
  const ipMalicious = abuseProvider?.available && (abuseProvider.reputation === 'malicious' || abuseProvider.reputation === 'suspicious');
  const ipPoints = abuseProvider?.reputation === 'malicious' ? 22 : abuseProvider?.reputation === 'suspicious' ? 12 : 0;
  indicators.push({
    id: 'malicious_ip_reputation',
    name: 'Malicious IP reputation',
    detected: Boolean(ipMalicious),
    status: !abuseProvider?.available ? 'unavailable' : ipMalicious ? 'triggered' : 'clear',
    explanation: !abuseProvider?.available
      ? `IP reputation data unavailable (${abuseProvider?.summary || 'not configured'}).`
      : ipMalicious
      ? `AbuseIPDB flagged the resolved IP (${abuseProvider.target}) with ${abuseProvider.abuseConfidenceScore}% abuse confidence.`
      : `AbuseIPDB reported clean IP reputation (${abuseProvider.abuseConfidenceScore}% confidence).`,
    riskContribution: ipPoints,
    maxContribution: 22,
    evidence: [abuseProvider?.summary || 'No IP reputation feed configured'],
    confidence: abuseProvider?.available ? 'high' : 'unavailable',
    dataAvailability: abuseProvider?.available ? 'available' : 'unavailable',
  });

  // 10. Malicious domain reputation (VirusTotal / Safe Browsing)
  const vtProvider = threatIntel.providers.find((p) => p.provider === 'VirusTotal');
  const sbProvider = threatIntel.providers.find((p) => p.provider === 'Google Safe Browsing');
  const domainFeedAvailable = Boolean(vtProvider?.available || sbProvider?.available);
  const domainMalicious =
    vtProvider?.reputation === 'malicious' ||
    sbProvider?.reputation === 'malicious' ||
    vtProvider?.reputation === 'suspicious';
  const domainPoints =
    vtProvider?.reputation === 'malicious' || sbProvider?.reputation === 'malicious'
      ? 25
      : vtProvider?.reputation === 'suspicious'
      ? 14
      : 0;
  indicators.push({
    id: 'malicious_domain_reputation',
    name: 'Malicious domain reputation',
    detected: Boolean(domainMalicious),
    status: !domainFeedAvailable ? 'unavailable' : domainMalicious ? 'triggered' : 'clear',
    explanation: !domainFeedAvailable
      ? 'Domain threat intelligence feeds (VirusTotal / Safe Browsing) are not configured or did not respond.'
      : domainMalicious
      ? 'One or more configured threat intelligence feeds flagged this domain/URL as malicious or suspicious.'
      : 'Configured domain threat intelligence feeds reported no malicious detections.',
    riskContribution: domainPoints,
    maxContribution: 25,
    evidence: [
      vtProvider?.summary || 'VirusTotal: not configured',
      sbProvider?.summary || 'Safe Browsing: not configured',
    ],
    confidence: domainFeedAvailable ? 'high' : 'unavailable',
    dataAvailability: domainFeedAvailable ? 'available' : 'unavailable',
  });

  // 11. DNS resolution & rebinding check
  const dnsAnomaly = dnsResult.dnsRebindingBlocked || dnsResult.lookupStatus === 'unresolved';
  const dnsPoints = dnsResult.dnsRebindingBlocked ? 15 : dnsResult.lookupStatus === 'unresolved' ? 6 : 0;
  indicators.push({
    id: 'dns_resolution_anomaly',
    name: 'DNS resolution & SSRF/rebinding check',
    detected: dnsAnomaly,
    status: dnsAnomaly ? 'triggered' : 'clear',
    explanation: dnsResult.dnsRebindingBlocked
      ? 'Domain resolved to private/reserved IP space, triggering DNS rebinding protection.'
      : dnsResult.lookupStatus === 'unresolved'
      ? 'Domain did not resolve to any public A or AAAA records.'
      : `Domain resolved cleanly to ${dnsResult.aRecords.length} IPv4 and ${dnsResult.aaaaRecords.length} IPv6 public address(es).`,
    riskContribution: dnsPoints,
    maxContribution: 15,
    evidence: [
      `A records: ${dnsResult.aRecords.length ? dnsResult.aRecords.join(', ') : 'none'}`,
      `AAAA records: ${dnsResult.aaaaRecords.length ? dnsResult.aaaaRecords.join(', ') : 'none'}`,
      ...(dnsResult.blockedPrivateIps.length
        ? [`Blocked private IPs: ${dnsResult.blockedPrivateIps.join(', ')}`]
        : []),
    ],
    confidence: 'high',
    dataAvailability: 'available',
  });

  const rawScore = indicators.reduce((sum, ind) => sum + ind.riskContribution, 0);
  const riskScore = Math.min(100, rawScore);
  const riskLevel = riskScore >= 65 ? 'high' : riskScore >= 30 ? 'suspicious' : 'low';

  return {
    riskScore,
    riskLevel,
    triggeredCount: indicators.filter((i) => i.detected).length,
    totalIndicators: indicators.length,
    heuristicDisclaimer:
      'This score is a heuristic assessment derived from URL structure, DNS observations, and available threat intelligence feeds — it is not a mathematically verified probability of phishing.',
    indicators,
  };
}
