"""Command-line interface for ConsentWatch."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

from consentwatch import __version__
from consentwatch.browser.manager import BrowserSessionManager
from consentwatch.browser.uk_verifier import verify_uk_environment
from consentwatch.config.settings import AuditSettings, load_settings
from consentwatch.evidence.manager import EvidenceManager, prune_expired_screenshots
from consentwatch.models import UKVerificationStatus
from consentwatch.reporting.exporter import CSVReportExporter
from consentwatch.scenarios.batch import BatchAuditOrchestrator, StrictUKVerificationError
from consentwatch.security.logging_utils import configure_logging
from consentwatch.security.network_policy import NetworkSecurityPolicy
from consentwatch.storage.repository import AuditRepository
from consentwatch.trackers.detector import TrackerDetector

app = typer.Typer(
    name="consentwatch",
    help="ConsentWatch — Production-ready cookie consent and tracking behaviour audit engine.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


def _db_path(output_dir: Path) -> Path:
    return output_dir / "consentwatch.db"


def _configure_runtime_logging(settings: AuditSettings) -> None:
    secrets_to_scrub: list[str] = []
    if settings.proxy_password is not None:
        secrets_to_scrub.append(settings.proxy_password.get_secret_value())
    if settings.anonymisation_salt is not None:
        secrets_to_scrub.append(settings.anonymisation_salt.get_secret_value())
    configure_logging(
        level=settings.log_level,
        json_format=settings.log_json,
        secrets=tuple(secrets_to_scrub),
    )


@app.command()
def version() -> None:
    """Display ConsentWatch version."""
    console.print(f"ConsentWatch v{__version__}")


@app.command()
def doctor(
    output: Annotated[
        Path, typer.Option("--output", "-o", help="Output directory to verify.")
    ] = Path("output"),
    config: Annotated[
        Path | None, typer.Option("--config", "-c", help="Optional YAML/JSON config file.")
    ] = None,
    skip_uk_check: Annotated[
        bool, typer.Option("--skip-uk-check", help="Skip live IP geolocation check.")
    ] = False,
) -> None:
    """Validate Python runtime, Playwright Chromium, permissions, tracker rules, and UK environment."""
    settings = load_settings(
        config_file=config,
        overrides={"output_dir": output, "skip_uk_preflight": skip_uk_check},
    )
    _configure_runtime_logging(settings)

    table = Table(title=f"ConsentWatch Doctor (v{__version__})")
    table.add_column("Check", style="bold")
    table.add_column("Status")
    table.add_column("Details")

    all_ok = True

    # 1. Python version
    py_ok = sys.version_info >= (3, 11)
    table.add_row(
        "Python Version",
        "[green]PASS[/green]" if py_ok else "[red]FAIL[/red]",
        f"{sys.version.split()[0]} (requires >= 3.11)",
    )
    all_ok = all_ok and py_ok

    # 2. Output permissions
    try:
        output.mkdir(parents=True, exist_ok=True)
        probe = output / ".consentwatch_write_test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        table.add_row("Output Directory", "[green]PASS[/green]", str(output.resolve()))
    except OSError as exc:
        all_ok = False
        table.add_row("Output Directory", "[red]FAIL[/red]", f"Not writable: {exc}")

    # 3. Tracker rules
    try:
        det = TrackerDetector(custom_rules_path=settings.custom_tracker_rules_path)
        table.add_row(
            "Tracker Rule Registry",
            "[green]PASS[/green]",
            f"Loaded {len(det.rules)} rules (version {det.rules_version})",
        )
    except Exception as exc:  # noqa: BLE001
        all_ok = False
        table.add_row("Tracker Rule Registry", "[red]FAIL[/red]", str(exc))

    # 4. Playwright Chromium launch
    async def _check_browser_and_uk() -> tuple[str | None, str | None, Any]:
        browser_ver: str | None = None
        browser_err: str | None = None
        try:
            async with BrowserSessionManager(
                settings, NetworkSecurityPolicy(allow_private_targets=True)
            ) as mgr:
                browser_ver = mgr.browser_version
        except Exception as exc:  # noqa: BLE001
            browser_err = str(exc)

        uk_res = await verify_uk_environment(settings)
        return browser_ver, browser_err, uk_res

    browser_ver, browser_err, uk_res = asyncio.run(_check_browser_and_uk())
    if browser_ver:
        table.add_row("Playwright Chromium", "[green]PASS[/green]", f"Chromium {browser_ver}")
    else:
        all_ok = False
        table.add_row(
            "Playwright Chromium",
            "[red]FAIL[/red]",
            f"{browser_err} (run: playwright install chromium)",
        )

    # 5. UK browsing environment check
    uk_badge = (
        "[green]VERIFIED_UK[/green]"
        if uk_res.status == UKVerificationStatus.VERIFIED_UK
        else "[yellow]UK_LOCATION_UNVERIFIED[/yellow]"
    )
    uk_detail = (
        f"Country={uk_res.observed_country_code or 'unknown'} "
        f"Region={uk_res.observed_region or '-'} "
        f"Proxy={'yes' if uk_res.via_proxy else 'no'} "
        f"Locale={uk_res.locale_configured}/{uk_res.timezone_configured}"
    )
    if uk_res.error_detail:
        uk_detail += f" | {uk_res.error_detail}"
    table.add_row("UK Browsing Preflight", uk_badge, uk_detail)

    console.print(table)
    if not all_ok:
        raise typer.Exit(code=1)


@app.command()
def audit(
    input_csv: Annotated[
        Path, typer.Option("--input", "-i", help="Input CSV file containing website URLs.")
    ],
    output: Annotated[Path, typer.Option("--output", "-o", help="Root output directory.")] = Path(
        "output"
    ),
    config: Annotated[
        Path | None, typer.Option("--config", "-c", help="Optional YAML/JSON config file.")
    ] = None,
    concurrency: Annotated[
        int | None, typer.Option("--concurrency", min=1, max=10, help="Concurrent websites.")
    ] = None,
    headless: Annotated[
        bool | None, typer.Option("--headless/--headed", help="Run headless or visible Chromium.")
    ] = None,
    strict_uk: Annotated[
        bool | None,
        typer.Option("--strict-uk/--no-strict-uk", help="Abort if UK exit IP is not verified."),
    ] = None,
    skip_uk_check: Annotated[
        bool | None,
        typer.Option(
            "--skip-uk-check", help="Skip UK IP preflight check (marks UK_LOCATION_UNVERIFIED)."
        ),
    ] = None,
    before_wait: Annotated[
        float | None, typer.Option("--before-wait", help="BEFORE observation seconds.")
    ] = None,
    post_wait: Annotated[
        float | None, typer.Option("--post-wait", help="Post-consent observation seconds.")
    ] = None,
    banner_wait_ms: Annotated[
        int | None, typer.Option("--banner-wait-ms", help="Max ms to wait for delayed banner.")
    ] = None,
    proxy: Annotated[
        str | None,
        typer.Option("--proxy", help="Authorised UK proxy server URL (credentials via env vars)."),
    ] = None,
    anonymise: Annotated[
        bool,
        typer.Option("--anonymise", help="Export anonymised research CSVs with separate key map."),
    ] = False,
    run_id: Annotated[
        str | None, typer.Option("--run-id", help="Optional explicit run identifier.")
    ] = None,
    allow_local_test_targets: Annotated[
        bool,
        typer.Option(
            "--allow-local-test-targets",
            help="Allow localhost/private targets ONLY for controlled local engineering tests.",
        ),
    ] = False,
) -> None:
    """Run BEFORE, REJECT, and ACCEPT isolated consent audits across websites in a CSV."""
    overrides: dict[str, Any] = {
        "output_dir": output,
        "concurrency": concurrency,
        "headless": headless,
        "strict_uk": strict_uk,
        "skip_uk_preflight": skip_uk_check,
        "before_observation_s": before_wait,
        "post_consent_observation_s": post_wait,
        "banner_wait_ms": banner_wait_ms,
        "proxy_server": proxy,
    }
    if allow_local_test_targets:
        overrides["allow_private_targets"] = True
        console.print(
            "[yellow]WARNING: Local/private target navigation enabled (--allow-local-test-targets). "
            "Use strictly for controlled engineering validation, never for untrusted URL lists.[/yellow]"
        )

    settings = load_settings(config_file=config, overrides=overrides)
    _configure_runtime_logging(settings)
    repo = AuditRepository(_db_path(settings.output_dir))

    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            MofNCompleteColumn(),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task_id = progress.add_task("Preparing audit...", total=1)

            def _on_event(ev: dict[str, Any]) -> None:
                etype = ev["type"]
                if etype == "run_started":
                    total = max(1, int(ev.get("total_scenarios", 1)))
                    progress.update(
                        task_id,
                        total=total,
                        completed=0,
                        description=f"Auditing ({ev['run_id']}) [UK={ev.get('uk_status')}]",
                    )
                elif etype == "scenario_completed":
                    progress.advance(task_id, 1)

            orchestrator = BatchAuditOrchestrator(settings=settings, repo=repo, on_event=_on_event)
            run_rec = asyncio.run(
                orchestrator.start_new_run(
                    csv_path=input_csv,
                    run_id=run_id,
                    anonymise_export=anonymise,
                )
            )
    except StrictUKVerificationError as exc:
        console.print(f"[red]BLOCKED BY STRICT UK MODE:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]Audit failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    finally:
        repo.close()

    _print_run_summary(run_rec)


@app.command()
def resume(
    run_id: Annotated[str, typer.Option("--run-id", help="Run ID to resume.")],
    output: Annotated[Path, typer.Option("--output", "-o", help="Root output directory.")] = Path(
        "output"
    ),
    config: Annotated[
        Path | None, typer.Option("--config", "-c", help="Optional YAML/JSON config file.")
    ] = None,
    concurrency: Annotated[int | None, typer.Option("--concurrency", min=1, max=10)] = None,
    strict_uk: Annotated[bool | None, typer.Option("--strict-uk/--no-strict-uk")] = None,
    skip_uk_check: Annotated[bool | None, typer.Option("--skip-uk-check")] = None,
    anonymise: Annotated[bool, typer.Option("--anonymise")] = False,
    allow_local_test_targets: Annotated[bool, typer.Option("--allow-local-test-targets")] = False,
) -> None:
    """Resume an interrupted or incomplete audit run from SQLite state."""
    overrides: dict[str, Any] = {
        "output_dir": output,
        "concurrency": concurrency,
        "strict_uk": strict_uk,
        "skip_uk_preflight": skip_uk_check,
    }
    if allow_local_test_targets:
        overrides["allow_private_targets"] = True

    settings = load_settings(config_file=config, overrides=overrides)
    _configure_runtime_logging(settings)
    repo = AuditRepository(_db_path(settings.output_dir))
    try:
        orchestrator = BatchAuditOrchestrator(settings=settings, repo=repo)
        run_rec = asyncio.run(orchestrator.resume_run(run_id=run_id, anonymise_export=anonymise))
    except StrictUKVerificationError as exc:
        console.print(f"[red]BLOCKED BY STRICT UK MODE:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]Resume failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    finally:
        repo.close()

    _print_run_summary(run_rec)


@app.command()
def retry(
    run_id: Annotated[
        str, typer.Option("--run-id", help="Run ID whose failures should be retried.")
    ],
    output: Annotated[Path, typer.Option("--output", "-o", help="Root output directory.")] = Path(
        "output"
    ),
    config: Annotated[
        Path | None, typer.Option("--config", "-c", help="Optional YAML/JSON config file.")
    ] = None,
    failed_only: Annotated[
        bool,
        typer.Option(
            "--failed-only/--include-inconclusive",
            help="Retry only FAILED scenarios or also INCONCLUSIVE ones.",
        ),
    ] = True,
    website_id: Annotated[
        list[str] | None,
        typer.Option("--website-id", help="Optional specific website_id(s) to retry."),
    ] = None,
    strict_uk: Annotated[bool | None, typer.Option("--strict-uk/--no-strict-uk")] = None,
    skip_uk_check: Annotated[bool | None, typer.Option("--skip-uk-check")] = None,
    allow_local_test_targets: Annotated[bool, typer.Option("--allow-local-test-targets")] = False,
) -> None:
    """Retry failed (or optionally inconclusive) websites/scenarios for an existing run."""
    overrides: dict[str, Any] = {
        "output_dir": output,
        "strict_uk": strict_uk,
        "skip_uk_preflight": skip_uk_check,
    }
    if allow_local_test_targets:
        overrides["allow_private_targets"] = True

    settings = load_settings(config_file=config, overrides=overrides)
    _configure_runtime_logging(settings)
    repo = AuditRepository(_db_path(settings.output_dir))
    try:
        orchestrator = BatchAuditOrchestrator(settings=settings, repo=repo)
        run_rec = asyncio.run(
            orchestrator.retry_run(
                run_id=run_id,
                include_inconclusive=not failed_only,
                website_ids=website_id,
            )
        )
    except StrictUKVerificationError as exc:
        console.print(f"[red]BLOCKED BY STRICT UK MODE:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]Retry failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    finally:
        repo.close()

    _print_run_summary(run_rec)


@app.command("export")
def export_cmd(
    run_id: Annotated[str, typer.Option("--run-id", help="Run ID to export.")],
    output: Annotated[
        Path, typer.Option("--output", "-o", help="Root output directory containing SQLite DB.")
    ] = Path("output"),
    dest: Annotated[
        Path | None, typer.Option("--dest", help="Optional custom export destination directory.")
    ] = None,
    anonymise: Annotated[
        bool,
        typer.Option(
            "--anonymise", help="Generate anonymised research CSV export + separate key mapping."
        ),
    ] = False,
    archive_zip: Annotated[
        bool,
        typer.Option(
            "--zip", help="Also bundle CSVs, manifest, and screenshots into a ZIP archive."
        ),
    ] = False,
) -> None:
    """Export structured CSV deliverables and manifest.json for a completed or partial run."""
    settings = load_settings(overrides={"output_dir": output})
    repo = AuditRepository(_db_path(settings.output_dir))
    try:
        exporter = CSVReportExporter(repo)
        target_dir = dest or (settings.output_dir / run_id)
        if anonymise and dest is None:
            target_dir = settings.output_dir / f"{run_id}_anonymised"

        salt = (
            settings.anonymisation_salt.get_secret_value() if settings.anonymisation_salt else None
        )
        written = exporter.export_run(
            run_id,
            target_dir,
            anonymise=anonymise,
            anonymisation_salt=salt,
        )
        if archive_zip:
            ev_mgr = EvidenceManager(settings.output_dir, run_id)
            zip_path = ev_mgr.create_evidence_archive()
            written["evidence_archive"] = zip_path

        table = Table(title=f"Exported Deliverables — {run_id}")
        table.add_column("Artifact", style="bold")
        table.add_column("Path")
        for key, path in written.items():
            table.add_row(key, str(path))
        console.print(table)
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]Export failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    finally:
        repo.close()


@app.command()
def prune(
    output: Annotated[Path, typer.Option("--output", "-o", help="Root output directory.")] = Path(
        "output"
    ),
    retention_days: Annotated[
        int, typer.Option("--retention-days", min=1, help="Delete screenshots older than N days.")
    ] = 30,
) -> None:
    """Prune expired evidence screenshots according to data retention policy."""
    removed = prune_expired_screenshots(output, retention_days)
    console.print(
        f"Pruned {len(removed)} screenshot file(s) older than {retention_days} day(s) in {output}."
    )


@app.command()
def serve(
    host: Annotated[
        str, typer.Option("--host", help="Bind host (keep 127.0.0.1 for local security).")
    ] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", min=1024, max=65535)] = 8000,
    output: Annotated[Path, typer.Option("--output", "-o", help="Root output directory.")] = Path(
        "output"
    ),
) -> None:
    """Launch the optional local research dashboard API server (localhost only by default)."""
    import os

    os.environ["CONSENTWATCH_OUTPUT_DIR"] = str(output)
    if host not in {"127.0.0.1", "localhost", "::1"}:
        console.print(
            "[yellow]WARNING: Binding ConsentWatch API outside localhost is NOT recommended "
            "because the local dashboard has no built-in authentication.[/yellow]"
        )
    try:
        import uvicorn
    except ImportError as exc:
        console.print(
            "[red]FastAPI/Uvicorn optional dependencies are not installed.[/red] "
            'Install with: pip install -e ".[api]"'
        )
        raise typer.Exit(code=1) from exc

    uvicorn.run("api.main:app", host=host, port=port, reload=False)


def _print_run_summary(run_rec: Any) -> None:
    table = Table(title=f"Audit Summary — {run_rec.run_id}")
    table.add_column("Metric", style="bold")
    table.add_column("Value")
    table.add_row("Status", run_rec.status.value)
    table.add_row("Valid Websites", str(run_rec.total_websites))
    table.add_row(
        "Invalid / Duplicate Rows", f"{run_rec.invalid_rows_count} / {run_rec.duplicate_rows_count}"
    )
    table.add_row("Completed Scenarios", str(run_rec.completed_scenarios))
    table.add_row("Inconclusive Scenarios", str(run_rec.inconclusive_scenarios))
    table.add_row("Failed Scenarios", str(run_rec.failed_scenarios))
    table.add_row(
        "UK Verification",
        run_rec.uk_check.status.value if run_rec.uk_check else "UK_LOCATION_UNVERIFIED",
    )
    table.add_row("Output Directory", run_rec.output_dir)
    console.print(table)


if __name__ == "__main__":
    app()
