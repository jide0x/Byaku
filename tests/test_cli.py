import json

from typer.testing import CliRunner

from byaku.cli import app

runner = CliRunner()


def _write_log(path):
    path.write_text(
        json.dumps(
            {
                "Records": [
                    {
                        "eventID": "e1",
                        "eventTime": "2026-12-01T12:00:00Z",
                        "eventName": "GetObject",
                        "eventSource": "s3.amazonaws.com",
                        "userIdentity": {
                            "type": "IAMUser",
                            "arn": "arn:aws:iam::123456789012:user/alice",
                        },
                    },
                    {
                        "eventID": "e2",
                        "eventTime": "2026-12-01T12:01:00Z",
                        "eventName": "PutObject",
                        "eventSource": "s3.amazonaws.com",
                        "errorCode": "AccessDenied",
                        "userIdentity": {
                            "type": "IAMUser",
                            "arn": "arn:aws:iam::123456789012:user/alice",
                        },
                    },
                ]
            }
        ),
        encoding="utf-8",
    )


def test_help_lists_commands() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "analyze" in result.output
    assert "generate" in result.output


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "byaku 0.1.0" in result.output


def test_analyze_rejects_missing_log() -> None:
    result = runner.invoke(
        app,
        ["analyze", "--logs", "does-not-exist.json", "--principal", "arn:aws:iam::1:role/x"],
    )
    assert result.exit_code != 0


def test_analyze_loads_events(tmp_path) -> None:
    log = tmp_path / "cloudtrail.json"
    _write_log(log)
    result = runner.invoke(
        app,
        [
            "analyze",
            "--logs",
            str(log),
            "--principal",
            "arn:aws:iam::123456789012:user/alice",
        ],
    )
    assert result.exit_code == 0
    assert "Loaded events: 2" in result.output
    assert "Denied calls: 1" in result.output


def test_analyze_reports_malformed_json(tmp_path) -> None:
    log = tmp_path / "bad.json"
    log.write_text("{not json", encoding="utf-8")
    result = runner.invoke(
        app,
        ["analyze", "--logs", str(log), "--principal", "arn:aws:iam::123456789012:user/alice"],
    )
    assert result.exit_code == 1
    assert "not valid JSON" in result.output


def test_analyze_accepts_log_directory(tmp_path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    _write_log(log_dir / "part-1.json")
    _write_log(log_dir / "part-2.json")
    result = runner.invoke(
        app,
        [
            "analyze",
            "--logs",
            str(log_dir),
            "--principal",
            "arn:aws:iam::123456789012:user/alice",
        ],
    )
    assert result.exit_code == 0
    assert "Loaded events: 4" in result.output


def test_generate_loads_events_before_placeholder(tmp_path) -> None:
    log = tmp_path / "cloudtrail.json"
    _write_log(log)
    result = runner.invoke(
        app,
        [
            "generate",
            "--logs",
            str(log),
            "--principal",
            "arn:aws:iam::123456789012:user/alice",
            "--output",
            str(tmp_path / "out"),
        ],
    )
    assert result.exit_code == 1
    assert "Loaded 2 CloudTrail event(s)" in result.output
