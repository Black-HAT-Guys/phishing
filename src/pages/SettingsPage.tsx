import { useEffect, useState } from 'react';
import { FlaskConical, KeyRound, Save, Trash2 } from 'lucide-react';
import { api } from '../api/client';
import type { PublicSettings } from '../types';

export function SettingsPage() {
  const [settings, setSettings] = useState<PublicSettings | null>(null);
  const [vtKey, setVtKey] = useState('');
  const [abuseKey, setAbuseKey] = useState('');
  const [sbKey, setSbKey] = useState('');
  const [ipinfoToken, setIpinfoToken] = useState('');
  const [dnsTimeout, setDnsTimeout] = useState('4000');
  const [apiTimeout, setApiTimeout] = useState('5000');
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const load = async () => {
    const res = await api.getSettings();
    setSettings(res.settings);
    setDnsTimeout(res.settings.dns_timeout_ms || '4000');
    setApiTimeout(res.settings.api_timeout_ms || '5000');
  };

  useEffect(() => {
    load();
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const payload: Record<string, string> = {
      dns_timeout_ms: dnsTimeout,
      api_timeout_ms: apiTimeout,
    };
    if (vtKey.trim()) payload.virustotal_api_key = vtKey.trim();
    if (abuseKey.trim()) payload.abuseipdb_api_key = abuseKey.trim();
    if (sbKey.trim()) payload.safe_browsing_api_key = sbKey.trim();
    if (ipinfoToken.trim()) payload.ipinfo_token = ipinfoToken.trim();

    const res = await api.updateSettings(payload);
    setSettings(res.settings);
    setVtKey('');
    setAbuseKey('');
    setSbKey('');
    setIpinfoToken('');
    setStatusMsg('Settings saved securely. API keys are masked and never returned in plaintext.');
  };

  const handleSeedDemo = async () => {
    const res = await api.seedDemo();
    setStatusMsg(`${res.message} Seeded ${res.seededScans} demo scans (${res.demoDomain}, ${res.safeDomain}).`);
  };

  const handleClearDemo = async () => {
    await api.clearDemo();
    setStatusMsg('All demonstration fixtures cleared from local database.');
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {statusMsg && <div className="alert-banner">{statusMsg}</div>}

      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">
              <KeyRound size={16} color="var(--green-muted)" />
              Threat Intelligence API Credentials & Timeouts
            </h3>
            <p className="card-subtitle">
              Credentials are stored server-side in SQLite and never exposed in plaintext to the browser. Leave a key field blank to keep its existing value.
            </p>
          </div>
        </div>

        <form onSubmit={handleSave} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="grid-2">
            <div>
              <label style={{ fontSize: 12.5, color: 'var(--text-secondary)', display: 'block', marginBottom: 6 }}>
                VirusTotal API Key {settings?.virustotal_api_key.configured ? `(Configured: ${settings.virustotal_api_key.masked})` : '(Not configured)'}
              </label>
              <input
                className="input mono"
                type="password"
                placeholder="Enter new VirusTotal v3 API key"
                value={vtKey}
                onChange={(e) => setVtKey(e.target.value)}
              />
            </div>

            <div>
              <label style={{ fontSize: 12.5, color: 'var(--text-secondary)', display: 'block', marginBottom: 6 }}>
                AbuseIPDB API Key {settings?.abuseipdb_api_key.configured ? `(Configured: ${settings.abuseipdb_api_key.masked})` : '(Not configured)'}
              </label>
              <input
                className="input mono"
                type="password"
                placeholder="Enter new AbuseIPDB v2 API key"
                value={abuseKey}
                onChange={(e) => setAbuseKey(e.target.value)}
              />
            </div>

            <div>
              <label style={{ fontSize: 12.5, color: 'var(--text-secondary)', display: 'block', marginBottom: 6 }}>
                Google Safe Browsing API Key {settings?.safe_browsing_api_key.configured ? `(Configured: ${settings.safe_browsing_api_key.masked})` : '(Not configured)'}
              </label>
              <input
                className="input mono"
                type="password"
                placeholder="Enter new Safe Browsing v4 API key"
                value={sbKey}
                onChange={(e) => setSbKey(e.target.value)}
              />
            </div>

            <div>
              <label style={{ fontSize: 12.5, color: 'var(--text-secondary)', display: 'block', marginBottom: 6 }}>
                IPinfo Token (Optional) {settings?.ipinfo_token.configured ? `(Configured: ${settings.ipinfo_token.masked})` : '(Fallback: ipwho.is)'}
              </label>
              <input
                className="input mono"
                type="password"
                placeholder="Enter IPinfo token"
                value={ipinfoToken}
                onChange={(e) => setIpinfoToken(e.target.value)}
              />
            </div>

            <div>
              <label style={{ fontSize: 12.5, color: 'var(--text-secondary)', display: 'block', marginBottom: 6 }}>
                DNS Lookup Timeout (ms)
              </label>
              <input
                className="input mono"
                type="number"
                min={1000}
                max={15000}
                value={dnsTimeout}
                onChange={(e) => setDnsTimeout(e.target.value)}
              />
            </div>

            <div>
              <label style={{ fontSize: 12.5, color: 'var(--text-secondary)', display: 'block', marginBottom: 6 }}>
                External API Timeout (ms)
              </label>
              <input
                className="input mono"
                type="number"
                min={1000}
                max={20000}
                value={apiTimeout}
                onChange={(e) => setApiTimeout(e.target.value)}
              />
            </div>
          </div>

          <div>
            <button className="btn btn-primary" type="submit">
              <Save size={15} />
              Save Configuration
            </button>
          </div>
        </form>
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">
              <FlaskConical size={16} color="var(--green-muted)" />
              Demonstration & Testing Mode Fixtures
            </h3>
            <p className="card-subtitle">
              Explicitly labelled demonstration records for testing the Domain–IP Relationship Explorer, Explainable Detection, and Multi-Scan Threat Timeline without mixing synthetic data into live scans.
            </p>
          </div>
        </div>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
          <button className="btn" type="button" onClick={handleSeedDemo}>
            <FlaskConical size={15} />
            Seed Demonstration Fixtures
          </button>
          <button className="btn" type="button" onClick={handleClearDemo}>
            <Trash2 size={15} />
            Clear Demonstration Fixtures
          </button>
        </div>
      </div>
    </div>
  );
}
