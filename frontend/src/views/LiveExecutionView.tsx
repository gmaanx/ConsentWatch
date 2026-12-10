import { useCallback, useEffect, useState } from 'react';
import { FileText, Play, RotateCcw, Square } from 'lucide-react';
import { api } from '../api';
import { StatusBadge } from '../components/StatusBadge';
import type { AuditDetailResponse, AuditRunRecord, ExecutionLogEntry, ScenarioAuditResult } from '../types';

interface LiveExecutionViewProps {
  runId: string | null;
  onSelectRun: (runId: string) => void;
  onInspectWebsite: (runId: string, websiteId: string) => void;
  onOpenReports: (runId: string) => void;
}

export function LiveExecutionView({
  runId,
  onSelectRun,
  onInspectWebsite,
  onOpenReports,
}: LiveExecutionViewProps) {
  const [runs, setRuns] = useState<AuditRunRecord[]>([]);
  const [detail, setDetail] = useState<AuditDetailResponse | null>(null);
  const [logs, setLogs] = useState<ExecutionLogEntry[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [actionBusy, setActionBusy] = useState(false);

  const loadRuns = useCallback(async () => {
    try {
      const list = await api.listAudits();
      setRuns(list);
      if (!runId && list.length > 0) {
        onSelectRun(list[0].run_id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch audit runs.');
    }
  }, [runId, onSelectRun]);

  const loadDetail = useCallback(async (id: string) => {
    try {
      const [d, l] = await Promise.all([api.getAudit(id), api.getLogs(id, 0)]);
      setDetail(d);
      setLogs(l);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch run details.');
    }
  }, []);

  useEffect(() => {
    void loadRuns();
  }, [loadRuns]);

  useEffect(() => {
    if (!runId) return;
    void loadDetail(runId);

    // Subscribe to real backend SSE events while active
    const es = new EventSource(`/api/audits/${encodeURIComponent(runId)}/events`);
    es.onmessage = () => {
      void loadDetail(runId);
    };
    es.onerror = () => {
      es.close();
    };

    const timer = window.setInterval(() => {
      void loadDetail(runId);
    }, 4000);

    return () => {
      es.close();
      window.clearInterval(timer);
    };
  }, [runId, loadDetail]);

  const handleAction = async (action: 'cancel' | 'resume' | 'retry') => {
    if (!runId) return;
    setActionBusy(true);
    setError(null);
    try {
      if (action === 'cancel') await api.cancelAudit(runId);
      if (action === 'resume') await api.resumeAudit(runId);
      if (action === 'retry') await api.retryAudit(runId, false);
      await loadDetail(runId);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to ${action} run.`);
    } finally {
      setActionBusy(false);
    }
  };

  const scenarioMap = new Map<string, Record<string, ScenarioAuditResult>>();
  for (const sc of detail?.scenarios || []) {
    const existing = scenarioMap.get(sc.website_id) || {};
    existing[sc.scenario] = sc;
    scenarioMap.set(sc.website_id, existing);
  }

  const totalScenarios = (detail?.run.total_websites || 0) * 3;
  const doneScenarios = detail
    ? detail.run.completed_scenarios +
      detail.run.inconclusive_scenarios +
      detail.run.failed_scenarios +
      detail.run.skipped_scenarios
    : 0;

  return (
    <div>
      <header className="page-header">
        <div>
          <h1 id="main-heading" tabIndex={-1}>
            Live Execution &amp; Run Monitor
          </h1>
          <p className="page-desc">
            Real-time progress streamed from the Playwright batch orchestrator and SQLite audit log.
          </p>
        </div>
        <div className="actions-row">
          <label htmlFor="run-picker" className="visually-hidden">
            Select audit run
          </label>
          <select
            id="run-picker"
            value={runId || ''}
            onChange={(e) => onSelectRun(e.target.value)}
            disabled={runs.length === 0}
          >
            {runs.length === 0 && <option value="">No audit runs yet</option>}
            {runs.map((r) => (
              <option key={r.run_id} value={r.run_id}>
                {r.run_id} ({r.status})
              </option>
            ))}
          </select>
          {runId && (
            <button type="button" className="btn" onClick={() => onOpenReports(runId)}>
              <FileText size={15} aria-hidden="true" />
              Open Reports
            </button>
          )}
        </div>
      </header>

      {error && (
        <div role="alert" className="notice notice-err">
          {error}
        </div>
      )}

      {!detail ? (
        <div className="empty-state">
          Select or start an audit run to monitor real-time scenario progress and logs.
        </div>
      ) : (
        <>
          <section className="panel" aria-labelledby="progress-heading">
            <div className="panel-header">
              <div>
                <h2 id="progress-heading" className="mono">
                  {detail.run.run_id}
                </h2>
                <div style={{ marginTop: '6px', display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                  <StatusBadge value={detail.is_active ? 'RUNNING' : detail.run.status} />
                  <StatusBadge value={detail.run.uk_check?.status || 'UK_LOCATION_UNVERIFIED'} />
                </div>
              </div>
              <div className="actions-row">
                {detail.is_active ? (
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={actionBusy}
                    onClick={() => void handleAction('cancel')}
                  >
                    <Square size={14} aria-hidden="true" />
                    Cancel Gracefully
                  </button>
                ) : (
                  <>
                    <button
                      type="button"
                      className="btn"
                      disabled={actionBusy}
                      onClick={() => void handleAction('resume')}
                    >
                      <Play size={14} aria-hidden="true" />
                      Resume Incomplete
                    </button>
                    <button
                      type="button"
                      className="btn"
                      disabled={actionBusy}
                      onClick={() => void handleAction('retry')}
                    >
                      <RotateCcw size={14} aria-hidden="true" />
                      Retry Failed
                    </button>
                  </>
                )}
              </div>
            </div>

            <div style={{ marginBottom: '10px', fontSize: '0.88rem', color: 'var(--text-secondary)' }}>
              Completed work: <strong>{doneScenarios}</strong> of <strong>{totalScenarios}</strong>{' '}
              isolated scenarios ({detail.run.completed_scenarios} completed ·{' '}
              {detail.run.inconclusive_scenarios} inconclusive · {detail.run.failed_scenarios}{' '}
              failed)
            </div>
            <progress
              className="audit-progress"
              value={doneScenarios}
              max={Math.max(1, totalScenarios)}
              aria-label="Scenario execution progress"
            />
            {detail.run.error_message && (
              <div role="alert" className="notice notice-err" style={{ marginTop: '12px', marginBottom: 0 }}>
                {detail.run.error_message}
              </div>
            )}
          </section>

          <section className="panel" aria-labelledby="websites-table-heading">
            <div className="panel-header">
              <h2 id="websites-table-heading">Website &amp; Scenario Status</h2>
            </div>
            <div tabIndex={0} role="region" aria-labelledby="websites-table-heading" className="table-wrapper">
              <table className="data-table">
                <caption>Per-website BEFORE, REJECT, and ACCEPT scenario outcomes</caption>
                <thead>
                  <tr>
                    <th scope="col">Website</th>
                    <th scope="col">CMP Detected</th>
                    <th scope="col">BEFORE</th>
                    <th scope="col">REJECT</th>
                    <th scope="col">ACCEPT</th>
                    <th scope="col">Evidence</th>
                  </tr>
                </thead>
                <tbody>
                  {detail.websites.map((site) => {
                    const scs = scenarioMap.get(site.website_id) || {};
                    const b = scs.BEFORE;
                    const r = scs.REJECT;
                    const a = scs.ACCEPT;
                    const cmp = b?.cmp_detection.cmp_name || r?.cmp_detection.cmp_name || '—';
                    return (
                      <tr key={site.website_id}>
                        <td>
                          <div className="mono" style={{ fontWeight: 600 }}>
                            {site.website_id}
                          </div>
                          <div className="mono truncate-url" style={{ color: 'var(--text-muted)' }}>
                            {site.normalised_url}
                          </div>
                        </td>
                        <td>{cmp}</td>
                        <td>
                          {b ? (
                            <div>
                              <StatusBadge value={b.result_status} />
                              {b.inconclusive_reason && (
                                <div className="field-hint">{b.inconclusive_reason}</div>
                              )}
                            </div>
                          ) : (
                            <span className="badge">PENDING</span>
                          )}
                        </td>
                        <td>
                          {r ? (
                            <div>
                              <StatusBadge value={r.result_status} />
                              {r.inconclusive_reason && (
                                <div className="field-hint">{r.inconclusive_reason}</div>
                              )}
                            </div>
                          ) : (
                            <span className="badge">PENDING</span>
                          )}
                        </td>
                        <td>
                          {a ? (
                            <div>
                              <StatusBadge value={a.result_status} />
                              {a.inconclusive_reason && (
                                <div className="field-hint">{a.inconclusive_reason}</div>
                              )}
                            </div>
                          ) : (
                            <span className="badge">PENDING</span>
                          )}
                        </td>
                        <td>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => onInspectWebsite(detail.run.run_id, site.website_id)}
                          >
                            Compare 3 Scenarios
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          <section className="panel" aria-labelledby="logs-heading">
            <div className="panel-header">
              <h2 id="logs-heading">Execution Logs ({logs.length})</h2>
            </div>
            <div className="log-console" role="log" aria-live="polite">
              {logs.length === 0 ? (
                <div className="log-line">No log entries recorded yet.</div>
              ) : (
                logs.map((entry) => (
                  <div key={entry.id} className="log-line">
                    [{entry.timestamp}] {entry.level.padEnd(7)} {entry.website_id ? `${entry.website_id} ` : ''}
                    {entry.scenario ? `(${entry.scenario}) ` : ''}
                    {entry.message}
                  </div>
                ))
              )}
            </div>
          </section>
        </>
      )}
    </div>
  );
}
