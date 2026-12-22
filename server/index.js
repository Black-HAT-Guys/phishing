import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import path from 'node:path';
import fs from 'node:fs';
import {
  listScans,
  getScanById,
  listObservedDomains,
  getPublicSettings,
  setSetting,
  deleteDemoRecords,
} from './db.js';
import { runSecurityScan } from './services/scanEngine.js';
import { buildDomainTimeline } from './services/timelineService.js';
import { seedDemoFixtures } from './services/demoFixtures.js';

const app = express();
const PORT = Number(process.env.PORT) || 3001;

app.use(
  helmet({
    contentSecurityPolicy: false,
  })
);
app.use(cors());
app.use(express.json({ limit: '256kb' }));

const scanLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Rate limit exceeded. Please wait before submitting more scans.' },
});

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', service: 'PhishGuard API', timestamp: new Date().toISOString() });
});

app.post('/api/scan', scanLimiter, async (req, res) => {
  try {
    const { url, checkRedirects = false } = req.body || {};
    const result = await runSecurityScan(url, { checkRedirects: Boolean(checkRedirects) });
    res.status(201).json(result);
  } catch (err) {
    const status = err.statusCode || 500;
    res.status(status).json({ error: err.message || 'Scan failed.' });
  }
});

app.get('/api/scans', (req, res) => {
  const limit = Math.min(200, Math.max(1, Number(req.query.limit) || 50));
  const includeDemo = req.query.includeDemo !== 'false';
  const scans = listScans({ limit, includeDemo });
  res.json({ scans });
});

app.get('/api/scans/:id', (req, res) => {
  const scan = getScanById(req.params.id);
  if (!scan) {
    return res.status(404).json({ error: 'Scan not found.' });
  }
  const timeline = buildDomainTimeline(scan.submittedDomain);
  res.json({ ...scan, timeline });
});

app.get('/api/dashboard', (req, res) => {
  const includeDemo = req.query.includeDemo !== 'false';
  const allScans = listScans({ limit: 500, includeDemo });

  const totalScans = allScans.length;
  const lowSuspicionCount = allScans.filter((s) => s.riskLevel === 'low').length;
  const suspiciousCount = allScans.filter((s) => s.riskLevel === 'suspicious').length;
  const highRiskCount = allScans.filter((s) => s.riskLevel === 'high').length;

  // Aggregate unique IPs and ASNs from actual scan records
  const ipMap = new Map();
  const asnMap = new Map();
  let feedsAvailableScans = 0;

  for (const scan of allScans) {
    if (scan.threatIntel?.availableCount > 0) {
      feedsAvailableScans += 1;
    }
    for (const ip of scan.ipIntel || []) {
      if (!ip.ip) continue;
      if (!ipMap.has(ip.ip)) {
        ipMap.set(ip.ip, {
          ip: ip.ip,
          version: ip.version,
          asn: ip.asn,
          hostingProvider: ip.hostingProvider,
          isp: ip.isp,
          country: ip.country,
          countryCode: ip.countryCode,
          city: ip.city,
          dataAvailable: ip.dataAvailable,
          seenInScans: 1,
          lastSeen: scan.createdAt,
          domains: [scan.submittedDomain],
        });
      } else {
        const entry = ipMap.get(ip.ip);
        entry.seenInScans += 1;
        if (!entry.domains.includes(scan.submittedDomain)) {
          entry.domains.push(scan.submittedDomain);
        }
      }
      if (ip.asn) {
        asnMap.set(ip.asn, (asnMap.get(ip.asn) || 0) + 1);
      }
    }
  }

  const recentScans = allScans.slice(0, 10);
  const latestScan = allScans[0] || null;
  const observedDomains = listObservedDomains();
  const recentTimelines = observedDomains.slice(0, 5).map((d) => buildDomainTimeline(d.domain));

  res.json({
    stats: {
      totalScans,
      lowSuspicionCount,
      suspiciousCount,
      highRiskCount,
      uniqueIps: ipMap.size,
      uniqueAsns: asnMap.size,
      feedsAvailableScans,
    },
    riskDistribution: [
      { level: 'low', label: 'Low Suspicion', count: lowSuspicionCount },
      { level: 'suspicious', label: 'Suspicious', count: suspiciousCount },
      { level: 'high', label: 'High Risk', count: highRiskCount },
    ],
    ipOverview: Array.from(ipMap.values()).slice(0, 20),
    recentScans,
    featuredGraph: latestScan ? latestScan.relationshipGraph : { nodes: [], edges: [] },
    featuredGraphDomain: latestScan ? latestScan.submittedDomain : null,
    recentTimelines,
    observedDomains,
  });
});

app.get('/api/ip-intel', (req, res) => {
  const includeDemo = req.query.includeDemo !== 'false';
  const scans = listScans({ limit: 500, includeDemo });
  const ipMap = new Map();

  for (const scan of scans) {
    for (const ip of scan.ipIntel || []) {
      if (!ip.ip) continue;
      if (!ipMap.has(ip.ip)) {
        ipMap.set(ip.ip, {
          ...ip,
          domains: [scan.submittedDomain],
          scanIds: [scan.id],
          maxRiskScore: scan.riskScore,
          lastSeen: scan.createdAt,
          isDemo: scan.isDemo,
        });
      } else {
        const existing = ipMap.get(ip.ip);
        if (!existing.domains.includes(scan.submittedDomain)) {
          existing.domains.push(scan.submittedDomain);
        }
        existing.scanIds.push(scan.id);
        existing.maxRiskScore = Math.max(existing.maxRiskScore, scan.riskScore);
      }
    }
  }

  res.json({ ips: Array.from(ipMap.values()) });
});

app.get('/api/timeline', (_req, res) => {
  const domains = listObservedDomains();
  const timelines = domains.map((d) => buildDomainTimeline(d.domain));
  res.json({ domains, timelines });
});

app.get('/api/timeline/:domain', (req, res) => {
  const timeline = buildDomainTimeline(req.params.domain);
  res.json(timeline);
});

app.get('/api/settings', (_req, res) => {
  res.json({ settings: getPublicSettings() });
});

app.put('/api/settings', (req, res) => {
  const body = req.body || {};
  const allowedKeys = [
    'virustotal_api_key',
    'abuseipdb_api_key',
    'safe_browsing_api_key',
    'ipinfo_token',
    'dns_timeout_ms',
    'api_timeout_ms',
    'demo_mode_enabled',
  ];

  for (const key of allowedKeys) {
    if (Object.prototype.hasOwnProperty.call(body, key) && body[key] !== undefined) {
      // If user sends empty string on a key field only when clearing, or new value
      setSetting(key, body[key]);
    }
  }

  res.json({ settings: getPublicSettings(), saved: true });
});

app.post('/api/demo/seed', (_req, res) => {
  const result = seedDemoFixtures();
  res.json({ ...result, message: 'Demonstration fixtures seeded.' });
});

app.delete('/api/demo/clear', (_req, res) => {
  deleteDemoRecords();
  res.json({ cleared: true });
});

// Serve built frontend if dist/ exists
const distDir = path.resolve(process.cwd(), 'dist');
if (fs.existsSync(distDir)) {
  app.use(express.static(distDir));
  app.get('*', (_req, res) => {
    res.sendFile(path.join(distDir, 'index.html'));
  });
}

app.listen(PORT, () => {
  console.log(`PhishGuard API listening on http://localhost:${PORT}`);
});
