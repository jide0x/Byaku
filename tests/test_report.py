import json
from datetime import UTC, datetime

from byaku.cloudtrail import normalize_event
from byaku.report import build_evidence, evidence_to_dict, write_evidence_json


def make_event(name: str, source: str, **overrides):
    raw = {
        "eventID": "evt-1",
        "eventTime": "2026-12-01T12:00:00Z",
        "eventName": name,
        "eventSource": source,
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
    raw.update(overrides)
    return normalize_event(raw)


def test_recommendation_records_all_required_evidence():
    report = build_evidence(
        [
            make_event(
                "HeadObject",
                "s3.amazonaws.com",
                eventID="evt-head",
                eventTime="2026-12-01T10:30:00Z",
            )
        ],
        generated_at=datetime(2026, 12, 30, tzinfo=UTC),
    )

    assert len(report.recommendations) == 1
    rec = report.recommendations[0]
    assert rec.action == "s3:GetObject"
    assert rec.principal == "arn:aws:iam::123456789012:user/alice"
    assert rec.observed_operation == "HeadObject"
    assert rec.resources == ("arn:aws:s3:::example-bucket/app.json",)
    assert rec.event_id == "evt-head"
    assert rec.event_time == datetime(2026, 12, 1, 10, 30, tzinfo=UTC)
    assert rec.succeeded is True
    assert rec.mapping_source
    assert all(url.startswith("https://docs.aws.amazon.com/") for url in rec.mapping_source)
    assert rec.access_level == "Read"
    assert rec.resource_types == ("object", "accesspointobject")
    assert rec.status == "observed"


def test_multiple_actions_each_get_evidence():
    report = build_evidence([make_event("CopyObject", "s3.amazonaws.com")])
    actions = [rec.action for rec in report.recommendations]
    assert actions == ["s3:GetObject", "s3:PutObject"]
    assert all(rec.event_id == "evt-1" for rec in report.recommendations)
    assert all(rec.mapping_source for rec in report.recommendations)
    roles = {rec.action: rec.resource_role for rec in report.recommendations}
    assert roles == {"s3:GetObject": "source", "s3:PutObject": "destination"}


def test_assumed_role_evidence_uses_canonical_issuer():
    event = make_event(
        "PutItem",
        "dynamodb.amazonaws.com",
        userIdentity={
            "type": "AssumedRole",
            "arn": "arn:aws:sts::123456789012:assumed-role/payment-service/session",
            "sessionContext": {
                "sessionIssuer": {
                    "type": "Role",
                    "arn": "arn:aws:iam::123456789012:role/payment-service",
                }
            },
        },
        resources=[
            {
                "ARN": "arn:aws:dynamodb:us-east-1:123456789012:table/payments",
                "accountId": "123456789012",
                "type": "AWS::DynamoDB::Table",
            }
        ],
    )
    report = build_evidence([event])
    rec = report.recommendations[0]
    assert rec.principal == "arn:aws:iam::123456789012:role/payment-service"
    assert rec.principal_arn_observed == (
        "arn:aws:sts::123456789012:assumed-role/payment-service/session"
    )
    assert rec.principal_attribution_status == "resolved"


def test_denied_requests_are_separate_and_not_recommendations():
    report = build_evidence(
        [
            make_event(
                "GetObject",
                "s3.amazonaws.com",
                eventID="evt-denied",
                errorCode="AccessDenied",
                errorMessage="not authorized",
            )
        ]
    )
    assert report.recommendations == ()
    assert len(report.denied_requests) == 1
    denied = report.denied_requests[0]
    assert denied.event_id == "evt-denied"
    assert denied.error_code == "AccessDenied"
    assert denied.succeeded is False
    assert denied.principal == "arn:aws:iam::123456789012:user/alice"
    assert denied.observed_operation == "GetObject"
    assert denied.resources == ("arn:aws:s3:::example-bucket/app.json",)


def test_failed_unmapped_and_unresolved_are_preserved():
    report = build_evidence(
        [
            make_event("GetObject", "s3.amazonaws.com", errorCode="NoSuchKey"),
            make_event("RunInstances", "ec2.amazonaws.com"),
            make_event("TransactWriteItems", "dynamodb.amazonaws.com"),
        ]
    )
    assert report.recommendations == ()
    assert len(report.failed_requests) == 1
    assert report.failed_requests[0].error_code == "NoSuchKey"
    assert len(report.unmapped_operations) == 1
    assert report.unmapped_operations[0].observed_operation == "RunInstances"
    assert len(report.unresolved_operations) == 1
    unresolved = report.unresolved_operations[0]
    assert unresolved.observed_operation == "TransactWriteItems"
    assert unresolved.mapping_source


def test_missing_resource_produces_warning_and_is_preserved():
    event = make_event("GetObject", "s3.amazonaws.com", resources=[])
    report = build_evidence([event])
    rec = report.recommendations[0]
    assert rec.resources == ()
    assert rec.status == "inferred_needs_review"
    assert any("No resource ARN observed" in warning for warning in rec.warnings)
    assert any("no wildcard resource was substituted" in warning for warning in rec.warnings)
    assert any("No resource ARN observed" in warning for warning in report.warnings)


def test_ambiguous_principal_marks_recommendation_for_review():
    event = make_event(
        "GetObject",
        "s3.amazonaws.com",
        userIdentity={
            "type": "AssumedRole",
            "arn": "arn:aws:sts::123456789012:assumed-role/app/session",
            "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::123456789012:role/other"}},
        },
    )
    report = build_evidence([event])
    rec = report.recommendations[0]
    assert rec.principal is None
    assert rec.status == "inferred_needs_review"
    assert any("Principal attribution is ambiguous" in warning for warning in rec.warnings)


def test_unsupported_operation_is_warning_not_speculative_permission():
    report = build_evidence([make_event("RunInstances", "ec2.amazonaws.com")])
    assert report.recommendations == ()
    assert len(report.unmapped_operations) == 1
    unmapped = report.unmapped_operations[0]
    assert unmapped.status == "unmapped"
    assert any("without a speculative permission" in warning for warning in unmapped.warnings)
    assert any("RunInstances" in warning for warning in report.warnings)


def test_incomplete_logging_coverage_warnings():
    management_event = make_event(
        "GetObject",
        "s3.amazonaws.com",
        eventCategory="Management",
        managementEvent=True,
    )
    report = build_evidence([management_event])
    assert any("CloudTrail coverage may be incomplete" in warning for warning in report.warnings)
    assert any("No CloudTrail data events observed" in warning for warning in report.warnings)

    data_event = make_event(
        "GetObject",
        "s3.amazonaws.com",
        eventCategory="Data",
        managementEvent=False,
    )
    data_report = build_evidence([data_event])
    assert any("CloudTrail coverage may be incomplete" in warning for warning in data_report.warnings)
    assert not any("No CloudTrail data events observed" in warning for warning in data_report.warnings)

    empty_report = build_evidence([])
    assert empty_report.recommendations == ()
    assert any("insufficient evidence" in warning for warning in empty_report.warnings)


def test_evidence_to_dict_is_serializable_and_written(tmp_path):
    report = build_evidence(
        [make_event("GetObject", "s3.amazonaws.com")],
        generated_at=datetime(2026, 12, 30, 12, 0, tzinfo=UTC),
    )
    data = evidence_to_dict(report)
    assert data["schema_version"] == 1
    assert data["generated_at"] == "2026-12-30T12:00:00+00:00"
    rec_data = data["recommendations"][0]
    assert rec_data["action"] == "s3:GetObject"
    assert rec_data["event_time"] == "2026-12-01T12:00:00+00:00"
    json.dumps(data)

    path = write_evidence_json(report, tmp_path / "out" / "evidence.json")
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert loaded == data
