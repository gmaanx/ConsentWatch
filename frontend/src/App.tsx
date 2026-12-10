import { useEffect, useState } from 'react';
import { Activity, FileBarChart2, LayoutDashboard, PlusCircle, ShieldCheck } from 'lucide-react';
import { LiveExecutionView } from './views/LiveExecutionView';
import { NewAuditView } from './views/NewAuditView';
import { OverviewView } from './views/OverviewView';
import { ReportsView } from './views/ReportsView';
import { WebsiteDetailView } from './views/WebsiteDetailView';

type Screen = 'overview' | 'new-audit' | 'live' | 'reports' | 'website-detail';

export function App() {
  const [screen, setScreen] = useState<Screen>('overview');
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [selectedWebsiteId, setSelectedWebsiteId] = useState<string | null>(null);

  useEffect(() => {
    const titles: Record<Screen, string> = {
      overview: 'Overview | ConsentWatch',
      'new-audit': 'New Audit | ConsentWatch',
      live: 'Live Execution | ConsentWatch',
      reports: 'Reports & Exports | ConsentWatch',
      'website-detail': `${selectedWebsiteId || 'Website'} | ConsentWatch`,
    };
    document.title = titles[screen];
  }, [screen, selectedWebsiteId]);

  const openRun = (runId: string) => {
    setSelectedRunId(runId);
    setScreen('live');
  };

  const openReports = (runId: string) => {
    setSelectedRunId(runId);
    setScreen('reports');
  };

  const openWebsiteDetail = (runId: string, websiteId: string) => {
    setSelectedRunId(runId);
    setSelectedWebsiteId(websiteId);
    setScreen('website-detail');
  };

  return (
    <div className="app-shell">
      <a href="#main-heading" className="skip-link visually-hidden">
        Skip to main content
      </a>

      <aside className="sidebar" aria-label="Application navigation">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            <ShieldCheck size={18} />
          </div>
          <div>
            <div className="brand-title">ConsentWatch</div>
            <div className="brand-sub">Consent &amp; Tracking Audit Engine</div>
          </div>
        </div>

        <nav aria-label="Primary">
          <ul className="nav-list">
            <li>
              <button
                type="button"
                className="nav-btn"
                aria-current={screen === 'overview' ? 'page' : undefined}
                onClick={() => setScreen('overview')}
              >
                <LayoutDashboard size={16} aria-hidden="true" />
                Overview
              </button>
            </li>
            <li>
              <button
                type="button"
                className="nav-btn"
                aria-current={screen === 'new-audit' ? 'page' : undefined}
                onClick={() => setScreen('new-audit')}
              >
                <PlusCircle size={16} aria-hidden="true" />
                New Audit
              </button>
            </li>
            <li>
              <button
                type="button"
                className="nav-btn"
                aria-current={screen === 'live' || screen === 'website-detail' ? 'page' : undefined}
                onClick={() => setScreen('live')}
              >
                <Activity size={16} aria-hidden="true" />
                Live Execution
              </button>
            </li>
            <li>
              <button
                type="button"
                className="nav-btn"
                aria-current={screen === 'reports' ? 'page' : undefined}
                onClick={() => setScreen('reports')}
              >
                <FileBarChart2 size={16} aria-hidden="true" />
                Reports &amp; Exports
              </button>
            </li>
          </ul>
        </nav>

        <div className="sidebar-footer">
          <strong>Local Research Workbench</strong>
          <br />
          Bound to <span className="mono">127.0.0.1</span>. Observes technical browser behaviour only;
          never makes GDPR compliance determinations.
        </div>
      </aside>

      <main className="main-area">
        {screen === 'overview' && (
          <OverviewView
            onNewAudit={() => setScreen('new-audit')}
            onOpenRun={openRun}
            onOpenReports={openReports}
          />
        )}
        {screen === 'new-audit' && <NewAuditView onAuditStarted={openRun} />}
        {screen === 'live' && (
          <LiveExecutionView
            runId={selectedRunId}
            onSelectRun={setSelectedRunId}
            onInspectWebsite={openWebsiteDetail}
            onOpenReports={openReports}
          />
        )}
        {screen === 'reports' && (
          <ReportsView
            runId={selectedRunId}
            onSelectRun={setSelectedRunId}
            onInspectWebsite={openWebsiteDetail}
          />
        )}
        {screen === 'website-detail' && selectedRunId && selectedWebsiteId && (
          <WebsiteDetailView
            runId={selectedRunId}
            websiteId={selectedWebsiteId}
            onBack={() => setScreen('live')}
          />
        )}
      </main>
    </div>
  );
}
