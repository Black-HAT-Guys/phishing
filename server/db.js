import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';

const DATA_DIR = path.resolve(process.cwd(), 'data');
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, 'phishguard.db');
const db = new DatabaseSync(DB_PATH);

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    url TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    submitted_domain TEXT NOT NULL,
    root_domain TEXT NOT NULL,
    subdomains_json TEXT NOT NULL,
    protocol TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL CHECK(risk_level IN ('low', 'suspicious', 'high')),
    is_demo INTEGER NOT NULL DEFAULT 0,
    dns_json TEXT NOT NULL,
    ip_intel_json TEXT NOT NULL,
    indicators_json TEXT NOT NULL,
    threat_intel_json TEXT NOT NULL,
    relationship_graph_json TEXT NOT NULL,
    redirect_info_json TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_scans_domain ON scans(submitted_domain);
  CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC);

  CREATE TABLE IF NOT EXISTS domain_observations (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    domain TEXT NOT NULL,
    a_records_json TEXT NOT NULL,
    aaaa_records_json TEXT NOT NULL,
    ips_json TEXT NOT NULL,
    asn TEXT,
    hosting_provider TEXT,
    domain_reputation TEXT,
    ip_reputation TEXT,
    threat_intel_summary TEXT,
    risk_score INTEGER NOT NULL,
    is_demo INTEGER NOT NULL DEFAULT 0,
    observed_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
  );

  CREATE INDEX IF NOT EXISTS idx_obs_domain_time ON domain_observations(domain, observed_at DESC);

  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
`);

const DEFAULT_SETTINGS = {
  virustotal_api_key: '',
  abuseipdb_api_key: '',
  safe_browsing_api_key: '',
  ipinfo_token: '',
  dns_timeout_ms: '4000',
  api_timeout_ms: '5000',
  demo_mode_enabled: 'true',
};

const insertDefaultSetting = db.prepare(`
  INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)
`);
const now = new Date().toISOString();
for (const [key, value] of Object.entries(DEFAULT_SETTINGS)) {
  insertDefaultSetting.run(key, value, now);
}

export function getSetting(key) {
  const row = db.prepare('SELECT value FROM settings WHERE key = ?').get(key);
  return row ? row.value : '';
}

export function setSetting(key, value) {
  db.prepare(`
    INSERT INTO settings (key, value, updated_at)
    VALUES (?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
  `).run(key, String(value ?? ''), new Date().toISOString());
}

export function getPublicSettings() {
  const rows = db.prepare('SELECT key, value, updated_at FROM settings').all();
  const map = {};
  for (const row of rows) {
    if (row.key.endsWith('_api_key') || row.key.endsWith('_token')) {
      const val = row.value || '';
      map[row.key] = {
        configured: val.length > 0,
        masked: val.length > 4 ? `${'•'.repeat(8)}${val.slice(-4)}` : val.length > 0 ? '••••' : '',
        updatedAt: row.updated_at,
      };
    } else {
      map[row.key] = row.value;
    }
  }
  return map;
}

export function saveScanRecord(record) {
  const stmt = db.prepare(`
    INSERT INTO scans (
      id, url, normalized_url, submitted_domain, root_domain, subdomains_json,
      protocol, risk_score, risk_level, is_demo, dns_json, ip_intel_json,
      indicators_json, threat_intel_json, relationship_graph_json, redirect_info_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  stmt.run(
    record.id,
    record.url,
    record.normalizedUrl,
    record.submittedDomain,
    record.rootDomain,
    JSON.stringify(record.subdomains),
    record.protocol,
    record.riskScore,
    record.riskLevel,
    record.isDemo ? 1 : 0,
    JSON.stringify(record.dns),
    JSON.stringify(record.ipIntel),
    JSON.stringify(record.indicators),
    JSON.stringify(record.threatIntel),
    JSON.stringify(record.relationshipGraph),
    JSON.stringify(record.redirectInfo),
    record.createdAt
  );
}

export function saveObservationRecord(obs) {
  const stmt = db.prepare(`
    INSERT INTO domain_observations (
      id, scan_id, domain, a_records_json, aaaa_records_json, ips_json,
      asn, hosting_provider, domain_reputation, ip_reputation,
      threat_intel_summary, risk_score, is_demo, observed_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  stmt.run(
    obs.id,
    obs.scanId,
    obs.domain,
    JSON.stringify(obs.aRecords),
    JSON.stringify(obs.aaaaRecords),
    JSON.stringify(obs.ips),
    obs.asn || null,
    obs.hostingProvider || null,
    obs.domainReputation || 'unavailable',
    obs.ipReputation || 'unavailable',
    obs.threatIntelSummary || 'No external threat intelligence configured',
    obs.riskScore,
    obs.isDemo ? 1 : 0,
    obs.observedAt
  );
}

export function hydrateScanRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    url: row.url,
    normalizedUrl: row.normalized_url,
    submittedDomain: row.submitted_domain,
    rootDomain: row.root_domain,
    subdomains: JSON.parse(row.subdomains_json),
    protocol: row.protocol,
    riskScore: row.risk_score,
    riskLevel: row.risk_level,
    isDemo: Boolean(row.is_demo),
    dns: JSON.parse(row.dns_json),
    ipIntel: JSON.parse(row.ip_intel_json),
    indicators: JSON.parse(row.indicators_json),
    threatIntel: JSON.parse(row.threat_intel_json),
    relationshipGraph: JSON.parse(row.relationship_graph_json),
    redirectInfo: JSON.parse(row.redirect_info_json),
    createdAt: row.created_at,
  };
}

export function getScanById(id) {
  const row = db.prepare('SELECT * FROM scans WHERE id = ?').get(id);
  return hydrateScanRow(row);
}

export function listScans({ limit = 50, includeDemo = true } = {}) {
  const sql = includeDemo
    ? 'SELECT * FROM scans ORDER BY created_at DESC LIMIT ?'
    : 'SELECT * FROM scans WHERE is_demo = 0 ORDER BY created_at DESC LIMIT ?';
  return db.prepare(sql).all(limit).map(hydrateScanRow);
}

export function getObservationsByDomain(domain) {
  const rows = db
    .prepare('SELECT * FROM domain_observations WHERE domain = ? ORDER BY observed_at ASC')
    .all(domain.toLowerCase());
  return rows.map((r) => ({
    id: r.id,
    scanId: r.scan_id,
    domain: r.domain,
    aRecords: JSON.parse(r.a_records_json),
    aaaaRecords: JSON.parse(r.aaaa_records_json),
    ips: JSON.parse(r.ips_json),
    asn: r.asn,
    hostingProvider: r.hosting_provider,
    domainReputation: r.domain_reputation,
    ipReputation: r.ip_reputation,
    threatIntelSummary: r.threat_intel_summary,
    riskScore: r.risk_score,
    isDemo: Boolean(r.is_demo),
    observedAt: r.observed_at,
  }));
}

export function listObservedDomains() {
  return db
    .prepare(`
      SELECT domain,
             COUNT(*) as observation_count,
             MAX(observed_at) as last_observed,
             MIN(observed_at) as first_observed,
             MAX(is_demo) as has_demo
      FROM domain_observations
      GROUP BY domain
      ORDER BY last_observed DESC
    `)
    .all();
}

export function deleteDemoRecords() {
  db.prepare('DELETE FROM domain_observations WHERE is_demo = 1').run();
  db.prepare('DELETE FROM scans WHERE is_demo = 1').run();
}

export default db;
