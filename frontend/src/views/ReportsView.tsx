import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Download, Filter, Shield } from 'lucide-react';
import { api } from '../api';
import { StatusBadge } from '../components/StatusBadge';
import type { AuditRunRecord, ReportRow } from '../types';

interface ReportsViewProps {
  runId: string | null;
  onSelectRun: (runId: string) => void;
  onInspectWebsite: (runId: string, websiteId: string) => void;
}

export function ReportsView({ runId, onSelectRun, onInspectWebsite }: ReportsViewProps) {
  const [runs, setRuns] = useState<AuditRunRecord[]>([]);
  const [rows, setRows] = useState<ReportRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [websiteFilter, setWebsiteFilter] = useState('');
  const [scenarioFilter, setScenarioFilter] = useState('');
  const [cmpFilter, setCmpFilter] = useState('');
  const [trackerFilter, setTrackerFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');

  useEffect(() => {
    void api.listAudits().then((list) => {
      setRuns(list);
      if (!runId && list.length > 0) {
        onSelectRun(list[0].run_id);
      }
    });
  }, [runId, onSelectRun]);

  const fetchRows = useCallback(
    async (id: string) => {
      setLoading(true);
      setError(null);
      try {
        const res = await api.queryReports(id, {
          website: websiteFilter,
          scenario: scenarioFilter,
          cmp_name: cmpFilter,
          tracker: trackerFilter,
          status: statusFilter,
        });
        setRows(res.rows);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to query reports.');
      } finally {
        setLoading(false);
      }
    },
    [websiteFilter, scenarioFilter, cmpFilter, trackerFilter, statusFilter],
  );

  useEffect(() => {
    if (runId) {
      void fetchRows(runId);
    }
  }, [runId, fetchRows]);

  const handleFilterSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (runId) void fetchRows(runId);
  };

  return (
    <div>
      <header className="page-header">
        <div>
          <h1 id="main-heading" tabIndex={-1}>
            Research Reports &amp; CSV Exports
          </h1>
          <p className="page-desc">
            Filter observed scenarios by website, scenario, CMP platform, tracking technology, or
            result status, and export reproducible UTF-8 CSV tables, evidence archives, or
            anonymised research bundles.
          </p>
        </div>
        <div className="actions-row">
          <label htmlFor="report-run-picker" className="visually-hidden">
            Audit run
          </label>
          <select
            id="report-run-picker"
            value={runId || ''}
            onChange={(e) => onSelectRun(e.target.value)}
            disabled={runs.length === 0}
          >
            {runs.length === 0 && <option value="">No runs available</option>}
            {runs.map((r) => (
              <option key={r.run_id} value={r.run_id}>
                {r.run_id} ({r.status})
              </option>
            ))}
          </select>
        </div>
      </header>

      {runId && (
        <section className="panel" aria-labelledby="exports-heading">
          <div className="panel-header">
            <h2 id="exports-heading">Export Deliverables</h2>
          </div>
          <div className="actions-row">
            {[
              ['summary.csv', 'summary.csv'],
              ['comparison.csv', 'comparison.csv'],
              ['cookies.csv', 'cookies.csv'],
              ['network_requests.csv', 'network_requests.csv'],
              ['tracker_detections.csv', 'tracker_detections.csv'],
              ['consent_signals.csv', 'consent_signals.csv'],
              ['manifest.json', 'manifest.json'],
            ].map(([artifact, label]) => (
              <a
                key={artifact}
                href={api.exportUrl(runId, artifact)}
                className="btn btn-sm"
                download
              >
                <Download size={13} aria-hidden="true" />
                {label}
              </a>
            ))}
            <a href={api.exportUrl(runId, 'evidence.zip')} className="btn btn-sm btn-primary" download>
              <Download size={13} aria-hidden="true" />
              Evidence Archive (.zip)
            </a>
            <a href={api.exportUrl(runId, 'anonymised.zip')} className="btn btn-sm" download>
              <Shield size={13} aria-hidden="true" />
              Anonymised Research Export (.zip)
            </a>
          </div>
        </section>
      )}

      <section className="panel" aria-labelledby="filters-heading">
        <div className="panel-header">
          <h2 id="filters-heading">Filter Scenarios</h2>
        </div>
        <search>
          <form onSubmit={handleFilterSubmit} className="form-grid">
            <div className="field">
              <label htmlFor="flt-website">Website ID or URL</label>
              <input
                id="flt-website"
                type="search"
                value={websiteFilter}
                onChange={(e) => setWebsiteFilter(e.target.value)}
                placeholder="e.g. example.co.uk"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
              />
            </div>

            <div className="field">
              <label htmlFor="flt-scenario">Scenario</label>
              <select
                id="flt-scenario"
                value={scenarioFilter}
                onChange={(e) => setScenarioFilter(e.target.value)}
              >
                <option value="">All scenarios</option>
                <option value="BEFORE">BEFORE</option>
                <option value="REJECT">REJECT</option>
                <option value="ACCEPT">ACCEPT</option>
              </select>
            </div>

            <div className="field">
              <label htmlFor="flt-cmp">CMP Platform</label>
              <select id="flt-cmp" value={cmpFilter} onChange={(e) => setCmpFilter(e.target.value)}>
                <option value="">All CMPs</option>
                <option value="CookieYes">CookieYes</option>
                <option value="Cookiebot">Cookiebot</option>
                <option value="OneTrust">OneTrust</option>
                <option value="Complianz">Complianz</option>
                <option value="UNKNOWN">UNKNOWN</option>
              </select>
            </div>

            <div className="field">
              <label htmlFor="flt-tracker">Tracking Technology</label>
              <select
                id="flt-tracker"
                value={trackerFilter}
                onChange={(e) => setTrackerFilter(e.target.value)}
              >
                <option value="">All trackers</option>
                <option value="Google Analytics 4">Google Analytics 4</option>
                <option value="Google Ads">Google Ads</option>
                <option value="Meta Pixel">Meta Pixel</option>
                <option value="Microsoft Clarity">Microsoft Clarity</option>
                <option value="Hotjar">Hotjar</option>
              </select>
            </div>

            <div className="field">
              <label htmlFor="flt-status">Result Status</label>
              <select
                id="flt-status"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
              >
                <option value="">All statuses</option>
                <option value="COMPLETED">COMPLETED</option>
                <option value="INCONCLUSIVE">INCONCLUSIVE</option>
                <option value="FAILED">FAILED</option>
                <option value="SKIPPED">SKIPPED</option>
              </select>
            </div>

            <div className="field" style={{ justifyContent: 'flex-end' }}>
              <button type="submit" className="btn btn-primary" disabled={!runId || loading}>
                <Filter size={14} aria-hidden="true" />
                Apply Filters
              </button>
            </div>
          </form>
        </search>
      </section>

      {error && (
        <div role="alert" className="notice notice-err">
          {error}
        </div>
      )}

      <section className="panel" aria-labelledby="results-heading">
        <div className="panel-header">
          <h2 id="results-heading">Matching Scenario Rows ({rows.length})</h2>
        </div>

        {!runId ? (
          <div className="empty-state">Select a completed or partial run to inspect report rows.</div>
        ) : rows.length === 0 ? (
          <div className="empty-state">No scenario rows match the current filter criteria.</div>
        ) : (
          <div tabIndex={0} role="region" aria-labelledby="results-heading" className="table-wrapper">
            <table className="data-table">
              <caption>Filtered audit scenario results</caption>
              <thead>
                <tr>
                  <th scope="col">Website</th>
                  <th scope="col">Scenario</th>
                  <th scope="col">CMP</th>
                  <th scope="col">Verification</th>
                  <th scope="col">Cookies</th>
                  <th scope="col">Trackers</th>
                  <th scope="col">Consent Mode</th>
                  <th scope="col">Status</th>
                  <th scope="col">Detail</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={`${r.website_id}-${r.scenario}`}>
                    <td>
                      <div className="mono" style={{ fontWeight: 600 }}>
                        {r.website_id}
                      </div>
                      <div className="mono truncate-url" style={{ color: 'var(--text-muted)' }}>
                        {r.original_url}
                      </div>
                    </td>
                    <td className="mono">{r.scenario}</td>
                    <td>
                      {r.cmp_name} <span className="field-hint">({r.cmp_confidence})</span>
                    </td>
                    <td>
                      <StatusBadge value={r.verification_status} />
                    </td>
                    <td>{r.cookie_count}</td>
                    <td>{r.detected_technologies.join(', ') || '—'}</td>
                    <td>
                      <StatusBadge value={r.consent_mode_status} />
                    </td>
                    <td>
                      <StatusBadge value={r.result_status} />
                      {r.inconclusive_reason && (
                        <div className="field-hint">{r.inconclusive_reason}</div>
                      )}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => onInspectWebsite(r.run_id, r.website_id)}
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
