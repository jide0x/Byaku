"""Byaku command-line interface."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer

from byaku import __version__
from byaku.cloudtrail import CloudTrailError, CloudTrailEvent, load_events
from byaku.identity import IdentityFilterError, filter_events
from byaku.policy import build_policy, policy_to_dict
from byaku.report import build_evidence, evidence_to_dict, render_review_markdown
from byaku.validation import PolicyValidationResult, validate_policy_document

app = typer.Typer(
    name="byaku",
    help="Evidence-driven AWS IAM permission discovery from exported CloudTrail logs.",
    no_args_is_help=True,
    add_completion=False,
)

LogsOption = Annotated[
    Path,
    typer.Option(
        "--logs",
        exists=True,
        file_okay=True,
        dir_okay=True,
        readable=True,
        help="Path to an exported CloudTrail JSON file or directory of export files.",
    ),
]
PrincipalOption = Annotated[
    str,
    typer.Option("--principal", help="IAM principal ARN to analyze."),
]
DaysOption = Annotated[
    int,
    typer.Option(
        "--days",
        min=1,
        help="Look back this many days from the reference time.",
    ),
]
ReferenceTimeOption = Annotated[
    str | None,
    typer.Option(
        "--reference-time",
        help=(
            "Timezone-aware ISO-8601 UTC reference time for the window "
            "(defaults to current UTC time)."
        ),
    ),
]
OutputOption = Annotated[
    Path,
    typer.Option(
        "--output",
        "-o",
        help="Directory where policy.json, evidence.json, and review.md are written.",
    ),
]
ValidatePolicyOption = Annotated[
    bool,
    typer.Option(
        "--validate-policy",
        help=(
            "Opt in to AWS IAM Access Analyzer ValidatePolicy via boto3. Requires AWS "
            "credentials and network; policy.json is still written to disk."
        ),
    ),
]


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"byaku {__version__}")
        raise typer.Exit()


@app.callback()
def cli_callback(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show the Byaku version and exit.",
        ),
    ] = False,
) -> None:
    """Byaku: inspect CloudTrail evidence and draft least-privilege IAM policies."""


def _parse_reference_time(value: str | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError as exc:
        raise typer.BadParameter(
            f"Invalid ISO-8601 timestamp: {value!r}", param_hint="--reference-time"
        ) from exc
    if parsed.tzinfo is None:
        raise typer.BadParameter(
            "Reference time must include a timezone offset or Z (UTC).",
            param_hint="--reference-time",
        )
    return parsed.astimezone(UTC)


def _validate_common(logs: Path, principal: str, days: int) -> None:
    if days < 1:
        raise typer.BadParameter("Must be at least 1.", param_hint="--days")
    if not principal.strip():
        raise typer.BadParameter("Principal ARN cannot be empty.", param_hint="--principal")
    if not logs.exists():
        raise typer.BadParameter(f"Log path does not exist: {logs}", param_hint="--logs")
    if not logs.is_file() and not logs.is_dir():
        raise typer.BadParameter(f"Log path is not a file or directory: {logs}", param_hint="--logs")


def _read_logs(logs: Path) -> list[CloudTrailEvent]:
    try:
        return load_events(logs)
    except CloudTrailError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc


def _filter_or_exit(
    events: list[CloudTrailEvent],
    principal: str,
    days: int,
    reference_time: datetime,
):
    try:
        return filter_events(events, principal, days, reference_time)
    except IdentityFilterError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc


def _write_artifacts(output_dir: Path, contents: dict[str, str | None]) -> None:
    """Write artifacts atomically; None removes a stale artifact."""
    if output_dir.exists() and not output_dir.is_dir():
        raise OSError(f"Output path is not a directory: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)

    temp_files: list[tuple[Path, Path]] = []
    try:
        for name, content in contents.items():
            final_path = output_dir / name
            if content is None:
                if final_path.exists() and final_path.is_file():
                    final_path.unlink()
                continue
            fd, temp_name = tempfile.mkstemp(
                prefix=f".{name}.", suffix=".tmp", dir=output_dir
            )
            temp_path = Path(temp_name)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
            temp_files.append((temp_path, final_path))
        for temp_path, final_path in temp_files:
            os.replace(temp_path, final_path)
    except OSError:
        for temp_path, _ in temp_files:
            try:
                temp_path.unlink()
            except OSError:
                pass
        raise


@app.command()
def analyze(
    logs: LogsOption,
    principal: PrincipalOption,
    days: DaysOption = 30,
    reference_time: ReferenceTimeOption = None,
) -> None:
    """Analyze an exported CloudTrail log and print a summary."""
    _validate_common(logs, principal, days)
    reference = _parse_reference_time(reference_time)
    events = _read_logs(logs)
    filtered = _filter_or_exit(events, principal, days, reference)
    scoped = filtered.events
    denied = sum(1 for event in scoped if event.is_denied)
    errors = sum(1 for event in scoped if event.is_error)

    typer.echo(f"Principal: {filtered.principal_arn}")
    typer.echo(
        f"Window: last {days} day(s) "
        f"({filtered.window_start.isoformat()} to {filtered.reference_time.isoformat()}, UTC)"
    )
    typer.echo(f"Loaded events: {len(events)} from {logs}")
    typer.echo(f"Events in scope: {len(scoped)}")
    typer.echo(f"Denied calls: {denied}")
    typer.echo(f"Other error calls: {errors - denied}")
    for warning in filtered.warnings:
        typer.echo(f"Warning: {warning}")


@app.command()
def generate(
    logs: LogsOption,
    principal: PrincipalOption,
    days: DaysOption = 30,
    output: OutputOption = Path("./out"),
    reference_time: ReferenceTimeOption = None,
    validate_policy: ValidatePolicyOption = False,
) -> None:
    """Generate policy.json, evidence.json, and review.md review artifacts."""
    _validate_common(logs, principal, days)
    reference = _parse_reference_time(reference_time)
    if output.exists() and not output.is_dir():
        typer.echo(f"Error: Output path is not a directory: {output}", err=True)
        raise typer.Exit(code=1)

    events = _read_logs(logs)
    filtered = _filter_or_exit(events, principal, days, reference)
    evidence = build_evidence(filtered.events)
    draft = build_policy(evidence, filtered.principal_arn)

    policy_document = policy_to_dict(draft)
    validation_result: PolicyValidationResult | None = None
    if validate_policy:
        if policy_document is None:
            validation_result = PolicyValidationResult(
                status="not_run",
                error="No deployable policy was generated; validation skipped.",
            )
        else:
            validation_result = validate_policy_document(policy_document)

    contents: dict[str, str | None] = {
        "policy.json": (
            None if policy_document is None else json.dumps(policy_document, indent=2) + "\n"
        ),
        "evidence.json": json.dumps(
            evidence_to_dict(evidence, validation=validation_result), indent=2
        )
        + "\n",
        "review.md": render_review_markdown(
            evidence, draft, filter_result=filtered, validation=validation_result
        ),
    }
    try:
        _write_artifacts(output, contents)
    except OSError as exc:
        typer.echo(f"Error: Could not write output to {output}: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(f"Loaded {len(events)} CloudTrail event(s) from {logs}")
    typer.echo(f"Events in scope: {len(filtered.events)}")
    if draft.has_deployable_policy:
        typer.echo(f"Policy draft: {output / 'policy.json'}")
    else:
        typer.echo("No deployable policy generated; policy.json was not written.")
    typer.echo(f"Evidence: {output / 'evidence.json'}")
    typer.echo(f"Review: {output / 'review.md'}")
    if validation_result is not None:
        if validation_result.status == "passed":
            typer.echo("AWS IAM Access Analyzer validation: passed (no findings).")
        elif validation_result.status == "findings":
            typer.echo(
                "AWS IAM Access Analyzer validation: "
                f"{len(validation_result.findings)} finding(s); see review.md."
            )
        elif validation_result.status == "not_run":
            typer.echo(
                "AWS IAM Access Analyzer validation: not run "
                f"({validation_result.error or 'skipped'})."
            )
        else:
            typer.echo(
                "AWS IAM Access Analyzer validation failed to run: "
                f"{validation_result.error or 'unknown error'}",
                err=True,
            )
            raise typer.Exit(code=1)


def main() -> None:
    """Console-script entry point."""
    app()
