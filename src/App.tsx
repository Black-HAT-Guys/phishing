import { useEffect, useState } from 'react';
import {
  Clock,
  LayoutDashboard,
  Network,
  Search,
  Server,
  Settings,
  Shield,
} from 'lucide-react';
import { DashboardPage } from './pages/DashboardPage';
import { ScannerPage } from './pages/ScannerPage';
import { IpExplorerPage } from './pages/IpExplorerPage';
import { TimelinePage } from './pages/TimelinePage';
import { SettingsPage } from './pages/SettingsPage';
import { RelationshipGraph } from './components/RelationshipGraph';
import { api } from './api/client';
import type { ScanRecord } from './types';

type NavTab = 'dashboard' | 'scanner' | 'relationships' | 'ip-intel' | 'timeline' | 'settings';

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'scanner', label: 'URL Scanner', icon: Search },
  { id: 'relationships', label: 'Relationship Explorer', icon: Network },
  { id: 'ip-intel', label: 'IP Intelligence', icon: Server },
  { id: 'timeline', label: 'Threat Timeline', icon: Clock },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('dashboard');
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [scansForGraph, setScansForGraph] = useState<ScanRecord[]>([]);
  const [graphScanId, setGraphScanId] = useState<string>('');

  useEffect(() => {
    if (activeTab === 'relationships') {
      api.getScans(30, true).then((res) => {
        setScansForGraph(res.scans);
        if (res.scans.length > 0 && !graphScanId) {
          setGraphScanId(res.scans[0].id);
        }
      });
    }
  }, [activeTab]);

  const handleSelectScan = (scanId: string) => {
    setSelectedScanId(scanId);
    setActiveTab('scanner');
  };

  const currentTabMeta = NAV_ITEMS.find((i) => i.id === activeTab);
  const selectedGraphScan = scansForGraph.find((s) => s.id === graphScanId) || scansForGraph[0];

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div>
          <div className="brand-header">
            <div className="brand-emblem">
              <Shield size={19} />
            </div>
            <div>
              <div className="brand-title">PHISHGUARD</div>
              <div className="brand-subtitle">Threat Intelligence Platform</div>
            </div>
          </div>

          <nav className="nav-list" aria-label="Primary Navigation">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={`nav-item ${activeTab === item.id ? 'active' : ''}`}
                  onClick={() => setActiveTab(item.id)}
                >
                  <Icon size={16} />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="sidebar-footer">
          <div style={{ fontSize: 11.5, color: 'var(--text-secondary)', padding: '0 6px' }}>
            Security Posture
          </div>
          <div className="badge badge-low" style={{ justifyContent: 'center' }}>
            SSRF & Rebinding Guard: ON
          </div>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-title">{currentTabMeta?.label || 'PhishGuard'}</div>
          <div className="topbar-actions">
            <span className="badge">Obsidian Intelligence v2.0</span>
          </div>
        </header>

        <main className="page-content">
          {activeTab === 'dashboard' && (
            <DashboardPage
              onSelectScan={handleSelectScan}
              onNavigate={(tab) => setActiveTab(tab as NavTab)}
            />
          )}

          {activeTab === 'scanner' && <ScannerPage selectedScanId={selectedScanId} />}

          {activeTab === 'relationships' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
              <div className="card">
                <div className="card-header">
                  <div>
                    <h3 className="card-title">
                      <Network size={16} color="var(--green-muted)" />
                      Select Scanned Target
                    </h3>
                    <p className="card-subtitle">
                      Inspect observed Domain, Subdomain, DNS, IPv4/IPv6, Hosting, ISP, and ASN relationships.
                    </p>
                  </div>
                </div>
                {scansForGraph.length === 0 ? (
                  <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
                    No scans available yet. Run a scan or load demonstration fixtures.
                  </div>
                ) : (
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                    {scansForGraph.map((s) => (
                      <button
                        key={s.id}
                        type="button"
                        className={`btn btn-sm ${selectedGraphScan?.id === s.id ? 'btn-primary' : ''}`}
                        onClick={() => setGraphScanId(s.id)}
                      >
                        <span className="mono">{s.submittedDomain}</span>
                        {s.isDemo && <span className="badge badge-demo">Demo</span>}
                      </button>
                    ))}
                  </div>
                )}
              </div>

              {selectedGraphScan && (
                <RelationshipGraph
                  graph={selectedGraphScan.relationshipGraph}
                  title={`Domain–IP Relationship Explorer — ${selectedGraphScan.submittedDomain}`}
                />
              )}
            </div>
          )}

          {activeTab === 'ip-intel' && <IpExplorerPage />}

          {activeTab === 'timeline' && <TimelinePage />}

          {activeTab === 'settings' && <SettingsPage />}
        </main>
      </div>
    </div>
  );
}

export default App;
