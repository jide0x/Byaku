"""Byaku command-line interface."""

from pathlib import Path

import typer

from byaku import __version__
from byaku.cloudtrail import CloudTrailError, CloudTrailEvent, load_events

app = typer.Typer(
    name="byaku",
    help="Evidence-driven AWS IAM permission discovery from exported CloudTrail logs.",
    no_args_is_help=True,
    add_completion=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"byaku {__version__}")
        raise typer.Exit()


@app.callback()
def cli_callback(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show the Byaku version and exit.",
    ),
) -> None:
    """Byaku: inspect CloudTrail evidence and draft least-privilege IAM policies."""
    return None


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


@app.command()
def analyze(
    logs: Path = typer.Option(
        ...,
        "--logs",
        exists=True,
        file_okay=True,
        dir_okay=True,
        readable=True,
        help="Path to an exported CloudTrail JSON file or directory of export files.",
    ),
    principal: str = typer.Option(
        ...,
        "--principal",
        help="IAM principal ARN to analyze.",
    ),
    days: int = typer.Option(
        30,
        "--days",
        min=1,
        help="Look back this many days from the reference time.",
    ),
) -> None:
    """Analyze an exported CloudTrail log and print a summary."""
    _validate_common(logs, principal, days)
    events = _read_logs(logs)
    denied = sum(1 for event in events if event.is_denied)
    errors = sum(1 for event in events if event.is_error)

    typer.echo(f"Principal: {principal}")
    typer.echo(f"Window: last {days} day(s)")
    typer.echo(f"Loaded events: {len(events)} from {logs}")
    typer.echo(f"Denied calls: {denied}")
    typer.echo(f"Other error calls: {errors - denied}")
    typer.echo("Note: principal/time filtering and permission mapping are not implemented yet.")


@app.command()
def generate(
    logs: Path = typer.Option(
        ...,
        "--logs",
        exists=True,
        file_okay=True,
        dir_okay=True,
        readable=True,
        help="Path to an exported CloudTrail JSON file or directory of export files.",
    ),
    principal: str = typer.Option(
        ...,
        "--principal",
        help="IAM principal ARN to analyze.",
    ),
    days: int = typer.Option(
        30,
        "--days",
        min=1,
        help="Look back this many days from the reference time.",
    ),
    output: Path = typer.Option(
        Path("./out"),
        "--output",
        "-o",
        help="Directory where policy.json, evidence.json, and review.md are written.",
    ),
) -> None:
    """Generate policy.json, evidence.json, and review.md review artifacts."""
    _validate_common(logs, principal, days)
    events = _read_logs(logs)
    typer.echo(f"Loaded {len(events)} CloudTrail event(s) from {logs}")
    typer.echo(
        f"byaku generate is scaffolded but not implemented yet (output would be {output}).",
        err=True,
    )
    raise typer.Exit(code=1)


def main() -> None:
    """Console-script entry point."""
    app()
