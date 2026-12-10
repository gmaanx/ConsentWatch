"""Optional local FastAPI backend serving real ConsentWatch audit data and live SSE updates.

Bound strictly to 127.0.0.1 by default. Never fabricates audit metrics, cookies, or progress.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import tempfile
import zipfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from consentwatch import __version__
from consentwatch.browser.uk_verifier import verify_uk_environment
from consentwatch.config.settings import AuditSettings, load_settings
from consentwatch.evidence.manager import EvidenceManager
from consentwatch.models import ResultStatus, ScenarioType
from consentwatch.reporting.exporter import CSVReportExporter
from consentwatch.scenarios.batch import (
    BatchAuditOrchestrator,
    StrictUKVerificationError,
    generate_run_id,
)
from consentwatch.security.logging_utils import configure_logging
from consentwatch.security.network_policy import NetworkSecurityPolicy
from consentwatch.security.redaction import safe_filename, safe_resolve_under
from consentwatch.storage.repository import AuditRepository
from consentwatch.validation.csv_loader import load_websites_from_csv_text

logger = logging.getLogger("consentwatch.api")


@dataclass
class ActiveRunState:
    run_id: str
    task: asyncio.Task[Any]
    cancel_event: asyncio.Event = field(default_factory=asyncio.Event)
    subscribers: list[asyncio.Queue[dict[str, Any]]] = field(default_factory=list)


class DashboardRuntime:
    """Holds repository, active background audit tasks, and SSE queues."""

    def __init__(self, output_dir: Path) -> None:
        self.output_dir = output_dir.resolve()
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.repo = AuditRepository(self.output_dir / "consentwatch.db")
        self.active_runs: dict[str, ActiveRunState] = {}

    def close(self) -> None:
        for state in list(self.active_runs.values()):
            state.cancel_event.set()
            if not state.task.done():
                state.task.cancel()
        self.repo.close()

    def broadcast(self, run_id: str, event: dict[str, Any]) -> None:
        state = self.active_runs.get(run_id)
        if state is None:
            return
        for queue in list(state.subscribers):
            with suppress(asyncio.QueueFull):
                queue.put_nowait(event)


def create_app(output_dir: Path | None = None) -> FastAPI:
    resolved_out = (
        output_dir
        if output_dir is not None
        else Path(os.environ.get("CONSENTWATCH_OUTPUT_DIR", "output"))
    )
    configure_logging()
    runtime = DashboardRuntime(resolved_out)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield
        runtime.close()

    app = FastAPI(
        title="ConsentWatch Local Research API",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.runtime = runtime

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "http://127.0.0.1:8000",
            "http://localhost:8000",
        ],
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "output_dir": str(runtime.output_dir),
            "active_run_ids": [
                rid for rid, st in runtime.active_runs.items() if not st.task.done()
            ],
        }

    @app.get("/api/uk-check")
    async def uk_check() -> dict[str, Any]:
        settings = load_settings(overrides={"output_dir": runtime.output_dir})
        check = await verify_uk_environment(settings)
        return check.model_dump(mode="json")

    @app.get("/api/overview")
    async def overview(run_id: str | None = Query(default=None)) -> dict[str, Any]:
        stats = runtime.repo.get_overview_stats(run_id=run_id)
        runs = runtime.repo.list_runs(limit=25)
        latest_uk = next((r.uk_check.model_dump(mode="json") for r in runs if r.uk_check), None)
        return {
            "stats": stats,
            "recent_runs": [r.model_dump(mode="json") for r in runs],
            "latest_uk_check": latest_uk,
            "active_run_ids": [
                rid for rid, st in runtime.active_runs.items() if not st.task.done()
            ],
        }

    @app.post("/api/audits/preview")
    async def preview_csv(
        file: UploadFile = File(...),
        allow_local_test_targets: bool = Form(default=False),
    ) -> dict[str, Any]:
        raw_bytes = await file.read()
        if len(raw_bytes) > 5 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="CSV file exceeds 5 MB limit.")
        try:
            text = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise HTTPException(status_code=400, detail="CSV file must be UTF-8 encoded.") from exc

        policy = NetworkSecurityPolicy(
            allow_private_targets=allow_local_test_targets,
            resolve_dns=False,
        )
        try:
            validation = load_websites_from_csv_text(
                text, safe_filename(file.filename or "upload.csv"), policy
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return validation.model_dump(mode="json")

    @app.post("/api/audits/start")
    async def start_audit(
        file: UploadFile = File(...),
        concurrency: int = Form(default=2),
        before_observation_s: float = Form(default=8.0),
        post_consent_observation_s: float = Form(default=8.0),
        banner_wait_ms: int = Form(default=6000),
        strict_uk: bool = Form(default=False),
        skip_uk_preflight: bool = Form(default=False),
        capture_screenshots: bool = Form(default=True),
        anonymise_export: bool = Form(default=False),
        allow_local_test_targets: bool = Form(default=False),
    ) -> dict[str, Any]:
        raw_bytes = await file.read()
        if len(raw_bytes) > 5 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="CSV file exceeds 5 MB limit.")
        try:
            text = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise HTTPException(status_code=400, detail="CSV must be UTF-8 encoded.") from exc

        run_id = generate_run_id()
        run_dir = safe_resolve_under(runtime.output_dir, run_id)
        run_dir.mkdir(parents=True, exist_ok=True)
        csv_disk_path = safe_resolve_under(run_dir, "input_websites.csv")
        csv_disk_path.write_text(text, encoding="utf-8")

        settings = load_settings(
            overrides={
                "output_dir": runtime.output_dir,
                "concurrency": max(1, min(concurrency, 10)),
                "before_observation_s": max(0.5, min(before_observation_s, 60.0)),
                "post_consent_observation_s": max(0.5, min(post_consent_observation_s, 60.0)),
                "banner_wait_ms": max(500, min(banner_wait_ms, 30000)),
                "strict_uk": strict_uk,
                "skip_uk_preflight": skip_uk_preflight,
                "capture_screenshots": capture_screenshots,
                "allow_private_targets": allow_local_test_targets,
            }
        )

        # Quick validation check before launching background worker
        preview_policy = NetworkSecurityPolicy(
            allow_private_targets=allow_local_test_targets, resolve_dns=False
        )
        try:
            val_res = load_websites_from_csv_text(text, str(csv_disk_path), preview_policy)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not val_res.valid_websites:
            raise HTTPException(
                status_code=400,
                detail="CSV contains no valid public websites after security validation.",
            )

        cancel_event = asyncio.Event()

        def _on_event(ev: dict[str, Any]) -> None:
            runtime.broadcast(run_id, ev)

        async def _runner() -> None:
            orch = BatchAuditOrchestrator(settings=settings, repo=runtime.repo, on_event=_on_event)
            try:
                await orch.start_new_run(
                    csv_path=csv_disk_path,
                    run_id=run_id,
                    cancel_event=cancel_event,
                    anonymise_export=anonymise_export,
                )
            except StrictUKVerificationError as exc:
                runtime.broadcast(
                    run_id, {"type": "run_error", "run_id": run_id, "message": str(exc)}
                )
            except Exception as exc:  # noqa: BLE001
                logger.exception("Background audit run %s failed: %s", run_id, exc)
                runtime.repo.update_run_status(
                    run_id, ResultStatus.FAILED, error_message=str(exc), completed=True
                )
                runtime.broadcast(
                    run_id, {"type": "run_error", "run_id": run_id, "message": str(exc)}
                )

        task = asyncio.create_task(_runner())
        runtime.active_runs[run_id] = ActiveRunState(
            run_id=run_id, task=task, cancel_event=cancel_event
        )
        return {
            "run_id": run_id,
            "valid_websites": len(val_res.valid_websites),
            "invalid_rows": len(val_res.invalid_rows),
            "duplicate_rows": len(val_res.duplicate_rows),
        }

    @app.get("/api/audits")
    async def list_audits(limit: int = Query(default=50, ge=1, le=200)) -> list[dict[str, Any]]:
        runs = runtime.repo.list_runs(limit=limit)
        out = []
        for r in runs:
            d = r.model_dump(mode="json")
            st = runtime.active_runs.get(r.run_id)
            d["is_active"] = bool(st is not None and not st.task.done())
            out.append(d)
        return out

    @app.get("/api/audits/{run_id}")
    async def get_audit(run_id: str) -> dict[str, Any]:
        run = runtime.repo.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"Audit run '{run_id}' not found.")
        websites = runtime.repo.get_run_websites(run_id, valid_only=True)
        invalid_rows = runtime.repo.get_invalid_rows(run_id)
        scenarios = runtime.repo.list_scenario_results(run_id, include_children=False)
        st = runtime.active_runs.get(run_id)
        return {
            "run": run.model_dump(mode="json"),
            "is_active": bool(st is not None and not st.task.done()),
            "websites": [w.model_dump(mode="json") for w in websites],
            "invalid_rows": [r.model_dump(mode="json") for r in invalid_rows],
            "scenarios": [s.model_dump(mode="json") for s in scenarios],
        }

    @app.get("/api/audits/{run_id}/logs")
    async def get_audit_logs(
        run_id: str,
        after_id: int = Query(default=0, ge=0),
        limit: int = Query(default=200, ge=1, le=1000),
    ) -> list[dict[str, Any]]:
        return runtime.repo.list_logs(run_id, after_id=after_id, limit=limit)

    @app.get("/api/audits/{run_id}/events")
    async def stream_audit_events(run_id: str) -> StreamingResponse:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=256)
        state = runtime.active_runs.get(run_id)
        if state is not None:
            state.subscribers.append(queue)

        async def _event_stream() -> AsyncIterator[str]:
            try:
                yield f"data: {json.dumps({'type': 'connected', 'run_id': run_id})}\n\n"
                while True:
                    st = runtime.active_runs.get(run_id)
                    if st is None or st.task.done():
                        while not queue.empty():
                            item = queue.get_nowait()
                            yield f"data: {json.dumps(item)}\n\n"
                        run = runtime.repo.get_run(run_id)
                        status_val = run.status.value if run else "UNKNOWN"
                        yield f"data: {json.dumps({'type': 'stream_end', 'run_id': run_id, 'status': status_val})}\n\n"
                        break
                    try:
                        event = await asyncio.wait_for(queue.get(), timeout=15.0)
                        yield f"data: {json.dumps(event)}\n\n"
                    except TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                st_cur = runtime.active_runs.get(run_id)
                if st_cur is not None and queue in st_cur.subscribers:
                    st_cur.subscribers.remove(queue)

        return StreamingResponse(_event_stream(), media_type="text/event-stream")

    @app.post("/api/audits/{run_id}/cancel")
    async def cancel_audit(run_id: str) -> dict[str, Any]:
        st = runtime.active_runs.get(run_id)
        if st is None or st.task.done():
            raise HTTPException(status_code=409, detail="Audit run is not currently active.")
        st.cancel_event.set()
        runtime.repo.append_log(run_id, "WARNING", "Graceful cancellation requested by operator.")
        return {"run_id": run_id, "cancellation_requested": True}

    @app.post("/api/audits/{run_id}/resume")
    async def resume_audit(run_id: str) -> dict[str, Any]:
        existing = runtime.repo.get_run(run_id)
        if existing is None:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
        st_cur = runtime.active_runs.get(run_id)
        if st_cur is not None and not st_cur.task.done():
            raise HTTPException(status_code=409, detail="Audit run is already active.")

        cfg = existing.config_snapshot
        settings = AuditSettings(
            output_dir=runtime.output_dir,
            concurrency=int(cfg.get("concurrency", 2)),
            before_observation_s=float(cfg.get("before_observation_s", 8.0)),
            post_consent_observation_s=float(cfg.get("post_consent_observation_s", 8.0)),
            banner_wait_ms=int(cfg.get("banner_wait_ms", 6000)),
            strict_uk=bool(cfg.get("strict_uk", False)),
            skip_uk_preflight=bool(cfg.get("skip_uk_preflight", False)),
            capture_screenshots=bool(cfg.get("capture_screenshots", True)),
            allow_private_targets=bool(cfg.get("allow_private_targets", False)),
        )
        cancel_event = asyncio.Event()

        async def _resumer() -> None:
            orch = BatchAuditOrchestrator(
                settings=settings,
                repo=runtime.repo,
                on_event=lambda ev: runtime.broadcast(run_id, ev),
            )
            try:
                await orch.resume_run(run_id=run_id, cancel_event=cancel_event)
            except Exception as exc:  # noqa: BLE001
                logger.exception("Resume failed for %s: %s", run_id, exc)
                runtime.broadcast(
                    run_id, {"type": "run_error", "run_id": run_id, "message": str(exc)}
                )

        task = asyncio.create_task(_resumer())
        runtime.active_runs[run_id] = ActiveRunState(
            run_id=run_id, task=task, cancel_event=cancel_event
        )
        return {"run_id": run_id, "resumed": True}

    @app.post("/api/audits/{run_id}/retry")
    async def retry_audit(
        run_id: str,
        include_inconclusive: bool = Query(default=False),
    ) -> dict[str, Any]:
        existing = runtime.repo.get_run(run_id)
        if existing is None:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
        st_cur = runtime.active_runs.get(run_id)
        if st_cur is not None and not st_cur.task.done():
            raise HTTPException(status_code=409, detail="Audit run is already active.")

        cfg = existing.config_snapshot
        settings = AuditSettings(
            output_dir=runtime.output_dir,
            concurrency=int(cfg.get("concurrency", 2)),
            before_observation_s=float(cfg.get("before_observation_s", 8.0)),
            post_consent_observation_s=float(cfg.get("post_consent_observation_s", 8.0)),
            banner_wait_ms=int(cfg.get("banner_wait_ms", 6000)),
            strict_uk=bool(cfg.get("strict_uk", False)),
            skip_uk_preflight=bool(cfg.get("skip_uk_preflight", False)),
            capture_screenshots=bool(cfg.get("capture_screenshots", True)),
            allow_private_targets=bool(cfg.get("allow_private_targets", False)),
        )
        cancel_event = asyncio.Event()

        async def _retrier() -> None:
            orch = BatchAuditOrchestrator(
                settings=settings,
                repo=runtime.repo,
                on_event=lambda ev: runtime.broadcast(run_id, ev),
            )
            try:
                await orch.retry_run(
                    run_id=run_id,
                    include_inconclusive=include_inconclusive,
                    cancel_event=cancel_event,
                )
            except Exception as exc:  # noqa: BLE001
                logger.exception("Retry failed for %s: %s", run_id, exc)
                runtime.broadcast(
                    run_id, {"type": "run_error", "run_id": run_id, "message": str(exc)}
                )

        task = asyncio.create_task(_retrier())
        runtime.active_runs[run_id] = ActiveRunState(
            run_id=run_id, task=task, cancel_event=cancel_event
        )
        return {"run_id": run_id, "retrying": True}

    @app.get("/api/audits/{run_id}/websites/{website_id}")
    async def get_website_detail(run_id: str, website_id: str) -> dict[str, Any]:
        run = runtime.repo.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
        websites = {w.website_id: w for w in runtime.repo.get_run_websites(run_id, valid_only=True)}
        site = websites.get(website_id)
        if site is None:
            raise HTTPException(status_code=404, detail=f"Website '{website_id}' not found in run.")
        scenarios = runtime.repo.list_scenario_results(
            run_id, website_id=website_id, include_children=True
        )
        by_scenario: dict[str, Any] = {}
        for sc in scenarios:
            d = sc.model_dump(mode="json")
            for shot in d.get("screenshots", []):
                shot["url"] = f"/api/evidence/{run_id}/{shot['relative_path']}"
            by_scenario[sc.scenario.value] = d

        return {
            "run": run.model_dump(mode="json"),
            "website": site.model_dump(mode="json"),
            "scenarios": {
                ScenarioType.BEFORE.value: by_scenario.get(ScenarioType.BEFORE.value),
                ScenarioType.REJECT.value: by_scenario.get(ScenarioType.REJECT.value),
                ScenarioType.ACCEPT.value: by_scenario.get(ScenarioType.ACCEPT.value),
            },
        }

    @app.get("/api/audits/{run_id}/reports")
    async def query_reports(
        run_id: str,
        website: str | None = Query(default=None),
        scenario: str | None = Query(default=None),
        cmp_name: str | None = Query(default=None),
        tracker: str | None = Query(default=None),
        status: str | None = Query(default=None),
    ) -> dict[str, Any]:
        run = runtime.repo.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
        scenarios = runtime.repo.list_scenario_results(run_id, include_children=True)
        rows: list[dict[str, Any]] = []
        for sc in scenarios:
            techs = sorted({d.technology_name for d in sc.tracker_detections})
            if (
                website
                and website.lower() not in sc.website_id.lower()
                and website.lower() not in sc.original_url.lower()
            ):
                continue
            if scenario and sc.scenario.value != scenario.upper():
                continue
            if cmp_name and sc.cmp_detection.cmp_name.lower() != cmp_name.lower():
                continue
            if tracker and not any(tracker.lower() == t.lower() for t in techs):
                continue
            if status and sc.result_status.value != status.upper():
                continue

            final_cookies = len(
                {(c.name, c.domain, c.path) for c in sc.cookies if c.snapshot_label == "final"}
            ) or len({(c.name, c.domain, c.path) for c in sc.cookies})
            rows.append(
                {
                    "run_id": sc.run_id,
                    "website_id": sc.website_id,
                    "original_url": sc.original_url,
                    "final_url": sc.final_url,
                    "scenario": sc.scenario.value,
                    "cmp_name": sc.cmp_detection.cmp_name,
                    "cmp_confidence": sc.cmp_detection.confidence.value,
                    "banner_observed": sc.cmp_detection.banner_observed,
                    "consent_action": sc.interaction.action_performed if sc.interaction else "NONE",
                    "verification_status": sc.verification.status.value
                    if sc.verification
                    else "NOT_APPLICABLE",
                    "cookie_count": final_cookies,
                    "tracking_request_count": sum(1 for r in sc.network_requests if r.tracker_name),
                    "detected_technologies": techs,
                    "consent_mode_status": sc.consent_mode.observation_status,
                    "result_status": sc.result_status.value,
                    "inconclusive_reason": sc.inconclusive_reason.value
                    if sc.inconclusive_reason
                    else None,
                    "duration_seconds": sc.duration_seconds,
                }
            )
        return {"run_id": run_id, "count": len(rows), "rows": rows}

    @app.get("/api/audits/{run_id}/export/{artifact}")
    async def download_export(run_id: str, artifact: str) -> FileResponse:
        run = runtime.repo.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")

        exporter = CSVReportExporter(runtime.repo)
        safe_run = safe_filename(run_id, max_length=64)
        run_dir = safe_resolve_under(runtime.output_dir, safe_run)

        allowed_csvs = {
            "summary.csv",
            "cookies.csv",
            "network_requests.csv",
            "tracker_detections.csv",
            "consent_signals.csv",
            "comparison.csv",
            "manifest.json",
        }
        if artifact in allowed_csvs:
            exporter.export_run(run_id, run_dir, anonymise=False)
            target = safe_resolve_under(run_dir, artifact)
            media = "application/json" if artifact.endswith(".json") else "text/csv; charset=utf-8"
            return FileResponse(target, media_type=media, filename=f"{safe_run}_{artifact}")

        if artifact == "evidence.zip":
            exporter.export_run(run_id, run_dir, anonymise=False)
            ev_mgr = EvidenceManager(runtime.output_dir, run_id)
            zip_path = ev_mgr.create_evidence_archive()
            return FileResponse(
                zip_path, media_type="application/zip", filename=f"{safe_run}_evidence.zip"
            )

        if artifact == "anonymised.zip":
            settings = load_settings(overrides={"output_dir": runtime.output_dir})
            salt = (
                settings.anonymisation_salt.get_secret_value()
                if settings.anonymisation_salt
                else None
            )
            tmp_dir = Path(tempfile.mkdtemp(prefix="cw_anon_"))
            anon_dir = tmp_dir / "anonymised"
            map_path = safe_resolve_under(runtime.output_dir, f"anonymisation_map_{safe_run}.csv")
            exporter.export_run(
                run_id,
                anon_dir,
                anonymise=True,
                anonymisation_salt=salt,
                mapping_output_path=map_path,
            )
            zip_path = tmp_dir / f"{safe_run}_anonymised.zip"
            with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for item in sorted(anon_dir.glob("*")):
                    if item.is_file():
                        zf.write(item, arcname=item.name)
            return FileResponse(
                zip_path, media_type="application/zip", filename=f"{safe_run}_anonymised.zip"
            )

        raise HTTPException(status_code=400, detail=f"Unsupported export artifact '{artifact}'.")

    @app.get("/api/evidence/{run_id}/{rel_path:path}")
    async def serve_evidence_file(run_id: str, rel_path: str) -> FileResponse:
        safe_run = safe_filename(run_id, max_length=64)
        run_dir = safe_resolve_under(runtime.output_dir, safe_run)
        try:
            target = safe_resolve_under(run_dir, rel_path)
        except ValueError as exc:
            raise HTTPException(status_code=403, detail="Invalid evidence path.") from exc
        if not target.exists() or not target.is_file() or target.suffix.lower() != ".png":
            raise HTTPException(status_code=404, detail="Evidence screenshot not found.")
        return FileResponse(target, media_type="image/png")

    # Serve compiled React dashboard if frontend/dist exists
    frontend_dist = Path(__file__).resolve().parent.parent / "frontend" / "dist"
    if frontend_dist.exists() and (frontend_dist / "index.html").exists():
        app.mount("/", StaticFiles(directory=str(frontend_dist), html=True), name="frontend")

    return app


app = create_app()
