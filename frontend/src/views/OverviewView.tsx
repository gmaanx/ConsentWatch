import { useEffect, useState } from 'react';
import { Globe, Play, RefreshCw } from 'lucide-react';
import { api } from '../api';
import { StatusBadge } from '../components/StatusBadge';
import type { OverviewResponse, UKEnvironmentCheck } from '../types';

interface OverviewViewProps {
  onNewAudit: () => void;
  onOpenRun: (runId: string) => void;
  onOpenReports: (runId: string) => void;
}

export function OverviewView({ onNewAudit, onOpenRun, onOpenReports }: OverviewViewProps) {
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [liveUk, setLiveUk] = useState<UKEnvironmentCheck | null>(null);
  const [loading, setLoading] = useState(true);
  const [checkingUk, setCheckingUk] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const ov = await api.getOverview();
      setData(ov);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load overview data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleUkCheck = async () => {
    setCheckingUk(true);
    try {
      const res = await api.checkUkEnvironment();
      setLiveUk(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'UK preflight check failed.');
    } finally {
      setCheckingUk(false);
    }
  };

  const ukCheck = liveUk || data?.latest_uk_check || null;

  return (
    <div>
      <header className="page-header">
        <div>
          <h1 id="main-heading" tabIndex={-1}>
            Audit Overview
          </h1>
          <p className="page-desc">
            Aggregated observations from persisted ConsentWatch SQLite runs. Figures reflect real
            executed browser scenarios only; inconclusive outcomes remain explicitly separated.
          </p>
        </div>
        <div className="actions-row">
          <button type="button" className="btn" onClick={() => void load()} disabled={loading}>
            <RefreshCw size={15} aria-hidden="true" />
            Refresh
          </button>
          <button type="button" className="btn btn-primary" onClick={onNewAudit}>
            <Play size={15} aria-hidden="true" />
            New Audit
          </button>
        </div>
      </header>

      {error && (
        <div role="alert" className="notice notice-err">
          <strong>Backend error:</strong> {error}
        </div>
      )}

      {loading && !data ? (
        <div className="panel" aria-busy="true">
          <div className="skeleton" style={{ width: '40%' }} />
          <div className="skeleton" style={{ width: '85%' }} />
          <div className="skeleton" style={{ width: '65%' }} />
        </div>
      ) : (
        data && (
          <>
            <section aria-label="Audit totals" className="metrics-strip">
              <div className="metric-cell">
                <div className="metric-label">Total Websites</div>
                <div className="metric-value">{data.stats.total_websites}</div>
              </div>
              <div className="metric-cell">
                <div className="metric-label">Completed Scenarios</div>
                <div className="metric-value">{data.stats.completed_scenarios}</div>
              </div>
              <div className="metric-cell">
                <div className="metric-label">Inconclusive Scenarios</div>
                <div className="metric-value">{data.stats.inconclusive_scenarios}</div>
              </div>
              <div className="metric-cell">
                <div className="metric-label">Failed Scenarios</div>
                <div className="metric-value">{data.stats.failed_scenarios}</div>
              </div>
            </section>

            <section className="panel" aria-labelledby="uk-env-heading">
              <div className="panel-header">
                <h2 id="uk-env-heading">UK Browsing Environment Verification</h2>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => void handleUkCheck()}
                  disabled={checkingUk}
                >
                  <Globe size={14} aria-hidden="true" />
                  {checkingUk ? 'Checking exit IP…' : 'Run Live UK Preflight Check'}
                </button>
              </div>
              {ukCheck ? (
                <dl className="kv-list">
                  <dt>Verification Status</dt>
                  <dd>
                    <StatusBadge value={ukCheck.status} />
                  </dd>
                  <dt>Observed Exit Country</dt>
                  <dd>
                    {ukCheck.observed_country_code || 'Unresolved'}
                    {ukCheck.observed_country_name ? ` (${ukCheck.observed_country_name})` : ''}
                    {ukCheck.observed_region ? ` — ${ukCheck.observed_region}` : ''}
                  </dd>
                  <dt>Proxy &amp; Browser Profile</dt>
                  <dd>
                    Proxy: {ukCheck.via_proxy ? 'Configured' : 'Direct connection'} · Locale:{' '}
                    <span className="mono">{ukCheck.locale_configured}</span> · Timezone:{' '}
                    <span className="mono">{ukCheck.timezone_configured}</span>
                  </dd>
                  <dt>Provider &amp; Timestamp</dt>
                  <dd className="mono">
                    {ukCheck.provider} · {ukCheck.verified_at}
                  </dd>
                  {ukCheck.error_detail && (
                    <>
                      <dt>Note</dt>
                      <dd>{ukCheck.error_detail}</dd>
                    </>
                  )}
                </dl>
              ) : (
                <p className="page-desc">
                  No UK IP geolocation preflight has been recorded yet. Locale and timezone alone do
                  not verify UK exit location—run a live preflight check before research batches.
                </p>
              )}
            </section>

            <div className="two-col">
              <section className="panel" aria-labelledby="cmp-dist-heading">
                <div className="panel-header">
                  <h2 id="cmp-dist-heading">Detected CMP Platforms</h2>
                </div>
                {data.stats.detected_cmps.length === 0 ? (
                  <div className="empty-state">
                    No CMP observations recorded yet. Start an audit to detect CookieYes, Cookiebot,
                    OneTrust, Complianz, or unidentified banners.
                  </div>
                ) : (
                  <div tabIndex={0} role="region" aria-labelledby="cmp-dist-heading" className="table-wrapper">
                    <table className="data-table">
                      <caption className="visually-hidden">Detected CMP platforms by website count</caption>
                      <thead>
                        <tr>
                          <th scope="col">Platform</th>
                          <th scope="col">Websites Observed</th>
                        </tr>
                      </thead>
                      <tbody>
                        {data.stats.detected_cmps.map((row) => (
                          <tr key={row.name}>
                            <td>{row.name}</td>
                            <td>{row.websites}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              <section className="panel" aria-labelledby="tracker-dist-heading">
                <div className="panel-header">
                  <h2 id="tracker-dist-heading">Observed Tracking Technologies</h2>
                </div>
                {data.stats.observed_trackers.length === 0 ? (
                  <div className="empty-state">
                    No client-side tracking detections recorded yet.
                  </div>
                ) : (
                  <div tabIndex={0} role="region" aria-labelledby="tracker-dist-heading" className="table-wrapper">
                    <table className="data-table">
                      <caption className="visually-hidden">Observed tracking technologies by website count</caption>
                      <thead>
                        <tr>
                          <th scope="col">Technology</th>
                          <th scope="col">Websites Observed</th>
                        </tr>
                      </thead>
                      <tbody>
                        {data.stats.observed_trackers.map((row) => (
                          <tr key={row.name}>
                            <td>{row.name}</td>
                            <td>{row.websites}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </div>

            <section className="panel" aria-labelledby="recent-runs-heading">
              <div className="panel-header">
                <h2 id="recent-runs-heading">Recent Audit Runs</h2>
              </div>
              {data.recent_runs.length === 0 ? (
                <div className="empty-state">
                  No audit runs exist in the SQLite database yet. Upload a CSV under New Audit or
                  execute <span className="mono">consentwatch audit --input websites.csv</span>.
                </div>
              ) : (
                <div tabIndex={0} role="region" aria-labelledby="recent-runs-heading" className="table-wrapper">
                  <table className="data-table">
                    <caption className="visually-hidden">Recent ConsentWatch batch audit runs</caption>
                    <thead>
                      <tr>
                        <th scope="col">Run ID</th>
                        <th scope="col">Created (UTC)</th>
                        <th scope="col">Status</th>
                        <th scope="col">UK Check</th>
                        <th scope="col">Websites</th>
                        <th scope="col">Completed</th>
                        <th scope="col">Inconclusive</th>
                        <th scope="col">Failed</th>
                        <th scope="col">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.recent_runs.map((run) => (
                        <tr key={run.run_id}>
                          <td className="mono">{run.run_id}</td>
                          <td className="mono">{run.created_at}</td>
                          <td>
                            <StatusBadge value={run.status} />
                          </td>
                          <td>
                            <StatusBadge value={run.uk_check?.status || 'UK_LOCATION_UNVERIFIED'} />
                          </td>
                          <td>{run.total_websites}</td>
                          <td>{run.completed_scenarios}</td>
                          <td>{run.inconclusive_scenarios}</td>
                          <td>{run.failed_scenarios}</td>
                          <td>
                            <div className="actions-row">
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => onOpenRun(run.run_id)}
                              >
                                Inspect Run
                              </button>
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => onOpenReports(run.run_id)}
                              >
                                Reports
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </>
        )
      )}
    </div>
  );
}
