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


def _write_policy_log(path, events):
    path.write_text(json.dumps({"Records": events}), encoding="utf-8")


def _generate_event(
    *,
    event_id="e1",
    event_time="2026-12-01T12:00:00Z",
    event_name="GetObject",
    event_source="s3.amazonaws.com",
    principal="arn:aws:iam::123456789012:user/alice",
    resources=None,
    **overrides,
):
    event = {
        "eventID": event_id,
        "eventTime": event_time,
        "eventName": event_name,
        "eventSource": event_source,
        "userIdentity": {"type": "IAMUser", "arn": principal},
        "resources": resources
        if resources is not None
        else [{"ARN": "arn:aws:s3:::example-bucket/app.json", "type": "AWS::S3::Object"}],
    }
    event.update(overrides)
    return event


def test_generate_writes_policy_evidence_and_review(tmp_path) -> None:
    log = tmp_path / "cloudtrail.json"
    _write_policy_log(
        log,
        [
            _generate_event(event_id="evt-ok"),
            _generate_event(event_id="evt-denied", errorCode="AccessDenied"),
            _generate_event(event_id="evt-unknown", event_name="RunInstances", event_source="ec2.amazonaws.com"),
        ],
    )
    out = tmp_path / "out"
    result = runner.invoke(
        app,
        [
            "generate",
            "--logs",
            str(log),
            "--principal",
            "arn:aws:iam::123456789012:user/alice",
            "--reference-time",
            "2026-12-30T12:00:00Z",
            "--output",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    policy = json.loads((out / "policy.json").read_text(encoding="utf-8"))
    assert policy["Statement"][0]["Action"] == ["s3:GetObject"]
    evidence = json.loads((out / "evidence.json").read_text(encoding="utf-8"))
    assert evidence["recommendations"][0]["event_id"] == "evt-ok"
    assert evidence["recommendations"][0]["mapping_source"]
    assert len(evidence["denied_requests"]) == 1
    assert len(evidence["unmapped_operations"]) == 1
    review = (out / "review.md").read_text(encoding="utf-8")
    assert "arn:aws:iam::123456789012:user/alice" in review
    assert "2026-11-30T12:00:00+00:00" in review
    assert "evt-ok" in review
    assert "evt-denied" in review
    assert "Coverage limitations" in review


def test_generate_empty_eligible_writes_no_policy_and_removes_stale(tmp_path) -> None:
    log = tmp_path / "cloudtrail.json"
    _write_policy_log(
        log,
        [_generate_event(event_id="denied", errorCode="AccessDenied")],
    )
    out = tmp_path / "out"
    out.mkdir()
    stale = out / "policy.json"
    stale.write_text('{"Version":"2012-10-17","Statement":[]}', encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "generate",
            "--logs",
            str(log),
            "--principal",
            "arn:aws:iam::123456789012:user/alice",
            "--reference-time",
            "2026-12-30T12:00:00Z",
            "--output",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    assert not stale.exists()
    assert "No deployable policy generated" in result.output
    assert (out / "evidence.json").exists()
    review = (out / "review.md").read_text(encoding="utf-8")
    assert "No deployable policy was generated" in review


def test_generate_filters_mixed_principals_and_ambiguous_sessions(tmp_path) -> None:
    log = tmp_path / "cloudtrail.json"
    ambiguous = _generate_event(
        event_id="ambiguous",
        userIdentity={
            "type": "AssumedRole",
            "arn": "arn:aws:sts::123456789012:assumed-role/app/session",
            "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::123456789012:role/other"}},
        },
    )
    _write_policy_log(
        log,
        [
            _generate_event(event_id="alice"),
            _generate_event(
                event_id="bob",
                principal="arn:aws:iam::123456789012:user/bob",
                resources=[{"ARN": "arn:aws:s3:::bob-bucket/app.json"}],
            ),
            ambiguous,
        ],
    )
    out = tmp_path / "out"
    result = runner.invoke(
        app,
        [
            "generate",
            "--logs",
            str(log),
            "--principal",
            "arn:aws:iam::123456789012:user/alice",
            "--reference-time",
            "2026-12-30T12:00:00Z",
            "--output",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    policy = json.loads((out / "policy.json").read_text(encoding="utf-8"))
    assert policy["Statement"][0]["Resource"] == ["arn:aws:s3:::example-bucket/app.json"]
    evidence = json.loads((out / "evidence.json").read_text(encoding="utf-8"))
    assert [rec["event_id"] for rec in evidence["recommendations"]] == ["alice"]
    review = (out / "review.md").read_text(encoding="utf-8")
    assert "Excluded 1 event(s) with ambiguous or unresolved principal attribution." in review
    assert "Excluded 1 event(s) for other principals." in review


def test_generate_time_window_excludes_old_events(tmp_path) -> None:
    log = tmp_path / "cloudtrail.json"
    _write_policy_log(
        log,
        [_generate_event(event_time="2026-10-01T00:00:00Z")],
    )
    out = tmp_path / "out"
    result = runner.invoke(
        app,
        [
            "generate",
            "--logs",
            str(log),
            "--principal",
            "arn:aws:iam::123456789012:user/alice",
            "--days",
            "30",
            "--reference-time",
            "2026-12-30T12:00:00Z",
            "--output",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    assert not (out / "policy.json").exists()
    assert "No deployable policy generated" in result.output


def test_generate_output_path_file_fails_safely(tmp_path) -> None:
    log = tmp_path / "cloudtrail.json"
    _write_policy_log(log, [_generate_event()])
    out_file = tmp_path / "out-file"
    out_file.write_text("not a dir", encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "generate",
            "--logs",
            str(log),
            "--principal",
            "arn:aws:iam::123456789012:user/alice",
            "--reference-time",
            "2026-12-30T12:00:00Z",
            "--output",
            str(out_file),
        ],
    )
    assert result.exit_code == 1
    assert "not a directory" in result.output
    assert out_file.read_text(encoding="utf-8") == "not a dir"
