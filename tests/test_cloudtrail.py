import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from byaku.cloudtrail import (
    CloudTrailEvent,
    InvalidEventError,
    InvalidLogFormatError,
    load_events,
    normalize_event,
    parse_cloudtrail_data,
)


def make_event(**overrides):
    event = {
        "eventID": "evt-1",
        "eventTime": "2026-12-01T12:34:56Z",
        "eventName": "GetObject",
        "eventSource": "s3.amazonaws.com",
        "awsRegion": "us-east-1",
        "recipientAccountId": "123456789012",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": "AIDAEXAMPLE",
            "arn": "arn:aws:iam::123456789012:user/alice",
            "accountId": "123456789012",
            "userName": "alice",
        },
        "resources": [
            {
                "ARN": "arn:aws:s3:::example-bucket/app.json",
                "accountId": None,
                "type": "AWS::S3::Object",
            }
        ],
    }
    event.update(overrides)
    return event


def test_load_records_envelope(tmp_path: Path):
    path = tmp_path / "cloudtrail.json"
    path.write_text(json.dumps({"Records": [make_event()]}), encoding="utf-8")

    events = load_events(path)

    assert len(events) == 1
    event = events[0]
    assert event.event_id == "evt-1"
    assert event.event_time == datetime(2026, 12, 1, 12, 34, 56, tzinfo=UTC)
    assert event.event_name == "GetObject"
    assert event.event_source == "s3.amazonaws.com"
    assert event.identity.user_name == "alice"
    assert event.identity.canonical_principal_arn == "arn:aws:iam::123456789012:user/alice"
    assert event.resources[0].arn == "arn:aws:s3:::example-bucket/app.json"
    assert event.is_error is False
    assert event.is_denied is False


def test_bare_list_and_single_event_supported():
    assert len(parse_cloudtrail_data([make_event()])) == 1
    assert len(parse_cloudtrail_data(make_event())) == 1


def test_assumed_role_uses_session_issuer():
    raw = make_event(
        userIdentity={
            "type": "AssumedRole",
            "principalId": "AROACCT:session",
            "arn": "arn:aws:sts::123456789012:assumed-role/payment-service/session",
            "accountId": "123456789012",
            "sessionContext": {
                "sessionIssuer": {
                    "type": "Role",
                    "principalId": "AROACCT",
                    "arn": "arn:aws:iam::123456789012:role/payment-service",
                    "accountId": "123456789012",
                    "userName": "payment-service",
                },
                "attributes": {
                    "mfaAuthenticated": "true",
                    "creationDate": "2026-12-01T10:00:00Z",
                },
            },
        }
    )

    event = normalize_event(raw)

    assert event.identity.is_assumed_role is True
    assert event.identity.arn == "arn:aws:sts::123456789012:assumed-role/payment-service/session"
    assert event.identity.session_issuer_arn == "arn:aws:iam::123456789012:role/payment-service"
    assert event.identity.canonical_principal_arn == "arn:aws:iam::123456789012:role/payment-service"
    assert event.identity.mfa_authenticated is True
    assert event.identity.session_creation_date == datetime(
        2026, 12, 1, 10, 0, tzinfo=UTC
    )


def test_error_fields_and_denial():
    event = normalize_event(
        make_event(errorCode="AccessDenied", errorMessage="not authorized", eventTime="2026-12-01T00:00:00+02:00")
    )
    assert event.is_error is True
    assert event.is_denied is True
    assert event.error_message == "not authorized"
    assert event.event_time == datetime(2026, 11, 30, 22, 0, tzinfo=UTC)


def test_invalid_json_rejected(tmp_path: Path):
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(InvalidLogFormatError):
        load_events(path)


def test_unsupported_shape_rejected():
    with pytest.raises(InvalidLogFormatError):
        parse_cloudtrail_data({"hello": "world"})
    with pytest.raises(InvalidLogFormatError):
        parse_cloudtrail_data({"Records": {}})


def test_missing_required_field_reports_index():
    bad = make_event()
    del bad["eventName"]
    with pytest.raises(InvalidEventError, match="Record 1.*eventName"):
        parse_cloudtrail_data([make_event(), bad])


def test_invalid_timestamp_rejected():
    with pytest.raises(InvalidEventError, match="eventTime"):
        normalize_event(make_event(eventTime="yesterday"))


def test_invalid_resources_rejected():
    with pytest.raises(InvalidEventError, match="resources"):
        normalize_event(make_event(resources="none"))
    with pytest.raises(InvalidEventError, match=r"resources\[0\]"):
        normalize_event(make_event(resources=["bad"]))


def test_missing_user_identity_is_tolerated():
    raw = make_event()
    del raw["userIdentity"]
    event = normalize_event(raw)
    assert isinstance(event, CloudTrailEvent)
    assert event.identity.canonical_principal_arn is None


def test_assumed_role_mismatched_issuer_is_ambiguous():
    raw = make_event(
        userIdentity={
            "type": "AssumedRole",
            "arn": "arn:aws:sts::123456789012:assumed-role/payment-service/session",
            "sessionContext": {
                "sessionIssuer": {
                    "type": "Role",
                    "arn": "arn:aws:iam::123456789012:role/other-role",
                }
            },
        }
    )
    identity = normalize_event(raw).identity
    assert identity.attribution_status == "ambiguous"
    assert identity.canonical_principal_arn is None
    assert "does not match" in (identity.attribution_note or "")


def test_assumed_role_without_issuer_is_unresolved():
    raw = make_event(
        userIdentity={
            "type": "AssumedRole",
            "arn": "arn:aws:sts::123456789012:assumed-role/payment-service/session",
        }
    )
    identity = normalize_event(raw).identity
    assert identity.attribution_status == "unresolved"
    assert identity.canonical_principal_arn is None


def test_jsonl_input(tmp_path: Path):
    path = tmp_path / "events.jsonl"
    path.write_text(
        "\n".join(json.dumps(make_event(eventID=f"e{i}", eventTime=f"2026-12-0{i}T00:00:00Z")) for i in (1, 2)) + "\n",
        encoding="utf-8",
    )
    events = load_events(path)
    assert [event.event_id for event in events] == ["e1", "e2"]


def test_gzip_input(tmp_path: Path):
    import gzip

    path = tmp_path / "export.json.gz"
    payload = json.dumps({"Records": [make_event()]}).encode("utf-8")
    path.write_bytes(gzip.compress(payload))
    events = load_events(path)
    assert len(events) == 1
    assert events[0].event_id == "evt-1"


def test_directory_with_multiple_files(tmp_path: Path):
    nested = tmp_path / "export" / "2026"
    nested.mkdir(parents=True)
    (nested / "part-1.json").write_text(
        json.dumps({"Records": [make_event(eventID="a")]}), encoding="utf-8"
    )
    (nested / "part-2.json").write_text(json.dumps([make_event(eventID="b")]), encoding="utf-8")
    (nested / "ignore.txt").write_text("not a log", encoding="utf-8")
    events = load_events(tmp_path / "export")
    assert [event.event_id for event in events] == ["a", "b"]


def test_event_history_envelope():
    inner = make_event()
    data = {"Events": [{"CloudTrailEvent": json.dumps(inner)}]}
    events = parse_cloudtrail_data(data)
    assert len(events) == 1
    assert events[0].event_name == "GetObject"
    assert events[0].identity.canonical_principal_arn == "arn:aws:iam::123456789012:user/alice"


def test_event_history_fallback_fields():
    inner = make_event()
    del inner["eventID"]
    inner.pop("eventTime")
    wrapper = {
        "EventId": "wrapper-id",
        "EventTime": "2026-12-02T00:00:00Z",
        "CloudTrailEvent": json.dumps(inner),
    }
    events = parse_cloudtrail_data({"Events": [wrapper]})
    assert events[0].event_id == "wrapper-id"
    assert events[0].event_time == datetime(2026, 12, 2, tzinfo=UTC)


def test_bad_jsonl_line_reports_line(tmp_path: Path):
    path = tmp_path / "bad.jsonl"
    path.write_text(
        json.dumps(make_event()) + "\n" + "{broken\n", encoding="utf-8"
    )
    with pytest.raises(InvalidLogFormatError, match="line 2"):
        load_events(path)
