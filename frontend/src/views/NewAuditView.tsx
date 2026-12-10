import { useEffect, useState, type FormEvent } from 'react';
import { FileSpreadsheet, Play, ShieldCheck } from 'lucide-react';
import { api } from '../api';
import { StatusBadge } from '../components/StatusBadge';
import type { CSVValidationResult, UKEnvironmentCheck } from '../types';

interface NewAuditViewProps {
  onAuditStarted: (runId: string) => void;
}

export function NewAuditView({ onAuditStarted }: NewAuditViewProps) {
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<CSVValidationResult | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [previewing, setPreviewing] = useState(false);

  const [concurrency, setConcurrency] = useState(2);
  const [beforeWait, setBeforeWait] = useState(8);
  const [postWait, setPostWait] = useState(8);
  const [bannerWaitMs, setBannerWaitMs] = useState(6000);
  const [strictUk, setStrictUk] = useState(false);
  const [skipUkPreflight, setSkipUkPreflight] = useState(false);
  const [captureScreenshots, setCaptureScreenshots] = useState(true);
  const [anonymiseExport, setAnonymiseExport] = useState(false);
  const [allowLocalTest, setAllowLocalTest] = useState(false);

  const [ukCheck, setUkCheck] = useState<UKEnvironmentCheck | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  useEffect(() => {
    void api
      .checkUkEnvironment()
      .then(setUkCheck)
      .catch(() => setUkCheck(null));
  }, []);

  const runPreview = async (selectedFile: File, allowLocal: boolean) => {
    setPreviewing(true);
    setPreviewError(null);
    try {
      const res = await api.previewCsv(selectedFile, allowLocal);
      setPreview(res);
    } catch (err) {
      setPreview(null);
      setPreviewError(err instanceof Error ? err.message : 'Failed to parse CSV file.');
    } finally {
      setPreviewing(false);
    }
  };

  const handleFileChange = (selected: File | null) => {
    setFile(selected);
    setSubmitError(null);
    if (selected) {
      void runPreview(selected, allowLocalTest);
    } else {
      setPreview(null);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!file) {
      setSubmitError('Select a UTF-8 CSV file containing a url column before starting.');
      return;
    }
    setSubmitting(true);
    setSubmitError(null);
    try {
      const res = await api.startAudit({
        file,
        concurrency,
        before_observation_s: beforeWait,
        post_consent_observation_s: postWait,
        banner_wait_ms: bannerWaitMs,
        strict_uk: strictUk,
        skip_uk_preflight: skipUkPreflight,
        capture_screenshots: captureScreenshots,
        anonymise_export: anonymiseExport,
        allow_local_test_targets: allowLocalTest,
      });
      onAuditStarted(res.run_id);
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : 'Unable to start audit run.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div>
      <header className="page-header">
        <div>
          <h1 id="main-heading" tabIndex={-1}>
            New Consent Audit
          </h1>
          <p className="page-desc">
            Upload a CSV of client-authorised websites, review server-side URL and security
            validation, configure isolated browser observation windows, and launch a batch run.
          </p>
        </div>
      </header>

      <section className="panel" aria-labelledby="uk-status-banner">
        <div className="panel-header">
          <h2 id="uk-status-banner">Current UK Browsing Environment</h2>
          {ukCheck && <StatusBadge value={ukCheck.status} />}
        </div>
        {ukCheck ? (
          <p className="page-desc">
            Observed exit country: <strong>{ukCheck.observed_country_code || 'Unknown'}</strong>
            {ukCheck.observed_country_name ? ` (${ukCheck.observed_country_name})` : ''} · Proxy:{' '}
            <strong>{ukCheck.via_proxy ? 'Enabled' : 'None'}</strong> · Locale:{' '}
            <span className="mono">{ukCheck.locale_configured}</span> /{' '}
            <span className="mono">{ukCheck.timezone_configured}</span>.{' '}
            {ukCheck.error_detail ? ukCheck.error_detail : ''}
          </p>
        ) : (
          <p className="page-desc">Checking current network exit country via configured geolocation provider…</p>
        )}
      </section>

      <form onSubmit={handleSubmit} className="panel" aria-labelledby="audit-form-heading">
        <div className="panel-header">
          <h2 id="audit-form-heading">Audit Configuration</h2>
        </div>

        <fieldset className="form-fieldset">
          <legend>Target Website CSV</legend>
          <div className="field">
            <label htmlFor="csv-upload">Website CSV file (UTF-8 / UTF-8 BOM, requires url column)</label>
            <input
              id="csv-upload"
              name="file"
              type="file"
              accept=".csv,text/csv"
              required
              onChange={(e) => handleFileChange(e.target.files?.[0] || null)}
            />
            <span className="field-hint">
              Invalid rows, duplicates, and private/internal network addresses are isolated without
              crashing the batch.
            </span>
          </div>
        </fieldset>

        <fieldset className="form-fieldset">
          <legend>Concurrency &amp; Observation Windows</legend>
          <div className="form-grid">
            <div className="field">
              <label htmlFor="concurrency-input">Concurrent Websites (1–10)</label>
              <input
                id="concurrency-input"
                name="concurrency"
                type="number"
                min={1}
                max={10}
                value={concurrency}
                onChange={(e) => setConcurrency(Number(e.target.value))}
              />
              <span className="field-hint">Recommended: 2 websites at a time (3 isolated scenarios each).</span>
            </div>

            <div className="field">
              <label htmlFor="before-wait-input">BEFORE Observation (seconds)</label>
              <input
                id="before-wait-input"
                name="before_observation_s"
                type="number"
                min={1}
                max={60}
                step={0.5}
                value={beforeWait}
                onChange={(e) => setBeforeWait(Number(e.target.value))}
              />
            </div>

            <div className="field">
              <label htmlFor="post-wait-input">Post-Consent Observation (seconds)</label>
              <input
                id="post-wait-input"
                name="post_consent_observation_s"
                type="number"
                min={1}
                max={60}
                step={0.5}
                value={postWait}
                onChange={(e) => setPostWait(Number(e.target.value))}
              />
            </div>

            <div className="field">
              <label htmlFor="banner-wait-input">Delayed Banner Wait (ms)</label>
              <input
                id="banner-wait-input"
                name="banner_wait_ms"
                type="number"
                min={500}
                max={30000}
                step={500}
                value={bannerWaitMs}
                onChange={(e) => setBannerWaitMs(Number(e.target.value))}
              />
            </div>
          </div>
        </fieldset>

        <fieldset className="form-fieldset">
          <legend>UK Verification, Evidence &amp; Safety Controls</legend>
          <div style={{ display: 'grid', gap: '10px' }}>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={strictUk}
                onChange={(e) => setStrictUk(e.target.checked)}
              />
              <span>Strict UK Mode — abort audit immediately if GB/UK exit IP cannot be verified</span>
            </label>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={skipUkPreflight}
                onChange={(e) => setSkipUkPreflight(e.target.checked)}
              />
              <span>Skip UK IP geolocation check (marks run explicitly as UK_LOCATION_UNVERIFIED)</span>
            </label>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={captureScreenshots}
                onChange={(e) => setCaptureScreenshots(e.target.checked)}
              />
              <span>Capture real PNG evidence screenshots with SHA-256 hashes</span>
            </label>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={anonymiseExport}
                onChange={(e) => setAnonymiseExport(e.target.checked)}
              />
              <span>Export anonymised research CSVs (keeps client re-identification map separate)</span>
            </label>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={allowLocalTest}
                onChange={(e) => {
                  const next = e.target.checked;
                  setAllowLocalTest(next);
                  if (file) void runPreview(file, next);
                }}
              />
              <span>Allow local test fixture URLs (engineering validation only — keep off for production)</span>
            </label>
          </div>
        </fieldset>

        {previewError && (
          <div role="alert" className="notice notice-err">
            {previewError}
          </div>
        )}
        {submitError && (
          <div role="alert" className="notice notice-err">
            {submitError}
          </div>
        )}

        <div className="actions-row">
          <button
            type="submit"
            className="btn btn-primary"
            disabled={submitting || previewing || !file || (preview !== null && preview.valid_websites.length === 0)}
          >
            <Play size={15} aria-hidden="true" />
            {submitting
              ? 'Starting Audit…'
              : `Start Audit${preview ? ` (${preview.valid_websites.length} websites · ${preview.valid_websites.length * 3} scenarios)` : ''}`}
          </button>
        </div>
      </form>

      {preview && (
        <section className="panel" aria-labelledby="csv-preview-heading">
          <div className="panel-header">
            <h2 id="csv-preview-heading">
              <FileSpreadsheet size={16} aria-hidden="true" style={{ verticalAlign: '-2px', marginRight: '6px' }} />
              CSV Input Validation Preview
            </h2>
            <div className="actions-row">
              <span className="badge badge-ok">
                <ShieldCheck size={13} aria-hidden="true" />
                {preview.valid_websites.length} Valid
              </span>
              {preview.duplicate_rows.length > 0 && (
                <span className="badge badge-warn">{preview.duplicate_rows.length} Duplicates</span>
              )}
              {preview.invalid_rows.length > 0 && (
                <span className="badge badge-err">{preview.invalid_rows.length} Invalid / Blocked</span>
              )}
            </div>
          </div>

          {preview.invalid_rows.length > 0 && (
            <div className="notice notice-warn">
              <strong>Excluded rows (will not crash batch):</strong>
              <ul style={{ margin: '6px 0 0', paddingLeft: '18px' }}>
                {preview.invalid_rows.map((r) => (
                  <li key={`${r.row_number}-${r.raw_url}`}>
                    Row {r.row_number} (<span className="mono">{r.raw_url || '<empty>'}</span>) —{' '}
                    <strong>{r.reason}</strong>: {r.error_message}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {preview.valid_websites.length > 0 && (
            <div tabIndex={0} role="region" aria-labelledby="csv-preview-heading" className="table-wrapper">
              <table className="data-table">
                <caption>Validated target websites queued in original CSV order</caption>
                <thead>
                  <tr>
                    <th scope="col">Row</th>
                    <th scope="col">Website ID</th>
                    <th scope="col">Normalised URL</th>
                    <th scope="col">Registrable Domain</th>
                    <th scope="col">Notes</th>
                  </tr>
                </thead>
                <tbody>
                  {preview.valid_websites.map((w) => (
                    <tr key={w.website_id}>
                      <td>{w.row_number}</td>
                      <td className="mono">{w.website_id}</td>
                      <td className="mono">{w.normalised_url}</td>
                      <td className="mono">{w.registrable_domain}</td>
                      <td>{w.notes || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
