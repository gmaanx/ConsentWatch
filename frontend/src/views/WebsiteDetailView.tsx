import { useEffect, useRef, useState } from 'react';
import { ArrowLeft, X } from 'lucide-react';
import { api } from '../api';
import { StatusBadge } from '../components/StatusBadge';
import type { ScenarioAuditResult, ScreenshotEvidence, WebsiteDetailResponse } from '../types';

interface WebsiteDetailViewProps {
  runId: string;
  websiteId: string;
  onBack: () => void;
}

export function WebsiteDetailView({ runId, websiteId, onBack }: WebsiteDetailViewProps) {
  const [data, setData] = useState<WebsiteDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [lightbox, setLightbox] = useState<ScreenshotEvidence | null>(null);
  const dialogRef = useRef<HTMLDialogElement | null>(null);

  useEffect(() => {
    setLoading(true);
    setError(null);
    void api
      .getWebsiteDetail(runId, websiteId)
      .then(setData)
      .catch((err) => setError(err instanceof Error ? err.message : 'Unable to load website audit detail.'))
      .finally(() => setLoading(false));
  }, [runId, websiteId]);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (lightbox && !dlg.open) {
      dlg.showModal();
    } else if (!lightbox && dlg.open) {
      dlg.close();
    }
  }, [lightbox]);

  const renderScenarioColumn = (label: 'BEFORE' | 'REJECT' | 'ACCEPT', sc: ScenarioAuditResult | null) => {
    if (!sc) {
      return (
        <section className="panel" aria-label={`${label} scenario`}>
          <div className="panel-header">
            <h2>{label}</h2>
            <span className="badge">NOT EXECUTED</span>
          </div>
          <div className="empty-state">Scenario has not yet completed for this website.</div>
        </section>
      );
    }

    const finalCookies = sc.cookies.filter((c) => c.snapshot_label === 'final');
    const displayCookies = finalCookies.length > 0 ? finalCookies : sc.cookies;
    const trackingReqs = sc.network_requests.filter((r) => r.tracker_name);

    return (
      <section className="panel" aria-label={`${label} scenario`}>
        <div className="panel-header">
          <h2>Scenario: {label}</h2>
          <StatusBadge value={sc.result_status} />
        </div>

        {(sc.inconclusive_reason || sc.error_message) && (
          <div className="notice notice-warn">
            <strong>Uncertainty / Diagnostic Detail:</strong>{' '}
            {sc.inconclusive_reason && <span className="mono">{sc.inconclusive_reason} — </span>}
            {sc.error_message || 'No further details recorded.'}
          </div>
        )}

        <dl className="kv-list">
          <dt>Final URL</dt>
          <dd className="mono">{sc.final_url || sc.original_url}</dd>
          <dt>Duration</dt>
          <dd>{sc.duration_seconds.toFixed(2)}s</dd>
          <dt>CMP Platform</dt>
          <dd>
            {sc.cmp_detection.cmp_name} ({sc.cmp_detection.confidence}) · Banner:{' '}
            {sc.cmp_detection.banner_observed ? 'Observed' : 'Not observed'}
            {sc.cmp_detection.in_iframe ? ' (iframe)' : ''}
            {sc.cmp_detection.in_shadow_dom ? ' (Shadow DOM)' : ''}
          </dd>
          <dt>Consent Action</dt>
          <dd>{sc.interaction ? sc.interaction.action_performed : 'NONE (Baseline)'}</dd>
          <dt>Verification</dt>
          <dd>
            <StatusBadge value={sc.verification?.status || 'NOT_APPLICABLE'} />
          </dd>
          <dt>Consent Mode</dt>
          <dd>
            <StatusBadge value={sc.consent_mode.observation_status} />
          </dd>
        </dl>

        {sc.verification && sc.verification.observed_evidence.length > 0 && (
          <>
            <h3>Verification Evidence</h3>
            <ul style={{ margin: 0, paddingLeft: '18px', fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
              {sc.verification.observed_evidence.map((ev, i) => (
                <li key={i}>{ev}</li>
              ))}
            </ul>
          </>
        )}

        <h3>Cookies Observed ({displayCookies.length})</h3>
        {sc.cookie_diff && (
          <p className="field-hint" style={{ marginTop: 0 }}>
            Diff vs pre-interaction: +{sc.cookie_diff.added.length} added · ~
            {sc.cookie_diff.changed.length} changed · -{sc.cookie_diff.removed.length} removed
          </p>
        )}
        {displayCookies.length === 0 ? (
          <p className="field-hint">No cookies observed in final snapshot.</p>
        ) : (
          <div className="table-wrapper" style={{ maxBlockSize: '210px' }} tabIndex={0} role="region" aria-label={`${label} cookies`}>
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col">Party</th>
                  <th scope="col">Domain</th>
                  <th scope="col">Flags</th>
                </tr>
              </thead>
              <tbody>
                {displayCookies.map((ck, idx) => (
                  <tr key={`${ck.name}-${ck.domain}-${idx}`}>
                    <td className="mono">{ck.name}</td>
                    <td>{ck.party}</td>
                    <td className="mono">{ck.domain}</td>
                    <td className="mono">
                      {ck.secure ? 'S' : '-'}
                      {ck.http_only ? 'H' : '-'} {ck.same_site || ''}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <h3>Tracking Technologies ({sc.tracker_detections.length} detections)</h3>
        {sc.tracker_detections.length === 0 ? (
          <p className="field-hint">No client-side trackers matched built-in/custom rules.</p>
        ) : (
          <ul style={{ margin: 0, paddingLeft: '18px', fontSize: '0.82rem' }}>
            {sc.tracker_detections.map((d) => (
              <li key={d.detection_id} style={{ marginBottom: '4px' }}>
                <strong>{d.technology_name}</strong> · <span className="mono">{d.observation_category}</span>{' '}
                ({d.phase}) — {d.evidence_summary}
              </li>
            ))}
          </ul>
        )}

        <h3>Network Timeline ({sc.network_requests.length} total · {trackingReqs.length} tracker)</h3>
        {sc.network_requests.length === 0 ? (
          <p className="field-hint">No network requests captured.</p>
        ) : (
          <div className="table-wrapper" style={{ maxBlockSize: '220px' }} tabIndex={0} role="region" aria-label={`${label} network requests`}>
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Phase</th>
                  <th scope="col">Host / Path</th>
                  <th scope="col">Status</th>
                  <th scope="col">Tracker</th>
                </tr>
              </thead>
              <tbody>
                {sc.network_requests.slice(0, 60).map((r) => (
                  <tr key={r.request_id}>
                    <td className="mono">{r.phase}</td>
                    <td className="mono" style={{ wordBreak: 'break-all' }}>
                      {r.hostname}
                      {r.path}
                    </td>
                    <td>{r.failed_reason ? 'FAILED' : r.response_status ?? '—'}</td>
                    <td>{r.tracker_name || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <h3>Google Consent Mode ({sc.consent_mode.signals.length} signals)</h3>
        {sc.consent_mode.cookieless_ping_note && (
          <div className="notice">{sc.consent_mode.cookieless_ping_note}</div>
        )}
        {sc.consent_mode.signals.length === 0 ? (
          <p className="field-hint">
            No Google Consent Mode dataLayer commands or documented network parameters observed.
          </p>
        ) : (
          <div className="table-wrapper" style={{ maxBlockSize: '200px' }} tabIndex={0} role="region" aria-label={`${label} consent mode signals`}>
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Source</th>
                  <th scope="col">Phase</th>
                  <th scope="col">Analytics</th>
                  <th scope="col">Ad Storage</th>
                  <th scope="col">Status</th>
                </tr>
              </thead>
              <tbody>
                {sc.consent_mode.signals.map((sig) => (
                  <tr key={sig.signal_id}>
                    <td className="mono">{sig.source}</td>
                    <td className="mono">{sig.phase}</td>
                    <td>{sig.analytics_storage}</td>
                    <td>{sig.ad_storage}</td>
                    <td>{sig.interpretation_status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <h3>Screenshots ({sc.screenshots.length})</h3>
        {sc.screenshots.length === 0 ? (
          <p className="field-hint">No screenshots captured for this scenario.</p>
        ) : (
          <div className="screenshot-grid">
            {sc.screenshots.map((shot) => (
              <button
                key={shot.evidence_id}
                type="button"
                className="screenshot-thumb"
                onClick={() => setLightbox(shot)}
              >
                <img
                  src={shot.url || `/api/evidence/${runId}/${shot.relative_path}`}
                  alt={`${label} ${shot.evidence_type} capture for ${websiteId}`}
                  loading="lazy"
                />
                <div className="screenshot-caption">{shot.evidence_type}</div>
              </button>
            ))}
          </div>
        )}
      </section>
    );
  };

  return (
    <div>
      <header className="page-header">
        <div>
          <button type="button" className="btn btn-sm" onClick={onBack} style={{ marginBottom: '10px' }}>
            <ArrowLeft size={14} aria-hidden="true" />
            Back to Run
          </button>
          <h1 id="main-heading" tabIndex={-1}>
            Website Audit Comparison: <span className="mono">{websiteId}</span>
          </h1>
          {data && (
            <p className="page-desc mono">
              {data.website.normalised_url} · Run: {data.run.run_id} · UK Status:{' '}
              {data.run.uk_check?.status || 'UK_LOCATION_UNVERIFIED'}
            </p>
          )}
        </div>
      </header>

      <div className="notice">
        <strong>Research interpretation note:</strong> ConsentWatch reports observed client-side
        browser behaviour only and does not make GDPR or legal compliance determinations.
      </div>

      {error && (
        <div role="alert" className="notice notice-err">
          {error}
        </div>
      )}

      {loading ? (
        <div className="panel" aria-busy="true">
          <div className="skeleton" style={{ width: '50%' }} />
          <div className="skeleton" style={{ width: '90%' }} />
        </div>
      ) : (
        data && (
          <div className="three-col">
            {renderScenarioColumn('BEFORE', data.scenarios.BEFORE)}
            {renderScenarioColumn('REJECT', data.scenarios.REJECT)}
            {renderScenarioColumn('ACCEPT', data.scenarios.ACCEPT)}
          </div>
        )
      )}

      <dialog
        ref={dialogRef}
        className="lightbox-dialog"
        aria-label="Evidence screenshot preview"
        onClose={() => setLightbox(null)}
      >
        {lightbox && (
          <div>
            <div className="panel-header">
              <div>
                <strong>{lightbox.evidence_type}</strong>{' '}
                <span className="mono field-hint">({lightbox.relative_path})</span>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setLightbox(null)}
                aria-label="Close screenshot preview"
              >
                <X size={14} aria-hidden="true" />
                Close
              </button>
            </div>
            <img
              src={lightbox.url || `/api/evidence/${runId}/${lightbox.relative_path}`}
              alt={`${lightbox.evidence_type} evidence capture`}
            />
            {lightbox.sha256 && (
              <p className="mono field-hint" style={{ marginBottom: 0, marginTop: '8px' }}>
                SHA-256: {lightbox.sha256}
              </p>
            )}
          </div>
        )}
      </dialog>
    </div>
  );
}
