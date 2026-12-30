import json
from datetime import UTC, datetime

from byaku.cloudtrail import normalize_event
from byaku.identity import filter_events
from byaku.policy import (
    build_policy,
    check_policy_coverage,
    policy_to_dict,
    simulation_requests,
    write_policy_json,
)
from byaku.report import build_evidence, render_review_markdown

ALICE = "arn:aws:iam::123456789012:user/alice"
OBJECT_ARN = "arn:aws:s3:::example-bucket/app.json"
BUCKET_ARN = "arn:aws:s3:::example-bucket"
TABLE_ARN = "arn:aws:dynamodb:us-east-1:123456789012:table/payments"
INDEX_ARN = "arn:aws:dynamodb:us-east-1:123456789012:table/payments/index/by-date"
QUEUE_ARN = "arn:aws:sqs:us-east-1:123456789012:jobs"
REFERENCE = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)


def event(
    name: str,
    source: str,
    *,
    event_id: str = "e1",
    event_time: str = "2026-12-01T12:00:00Z",
    identity: dict | None = None,
    resources: list[dict] | None = None,
    **overrides,
):
    raw = {
        "eventID": event_id,
        "eventTime": event_time,
        "eventName": name,
        "eventSource": source,
        "userIdentity": identity
        or {
            "type": "IAMUser",
            "principalId": "AIDAEXAMPLE",
            "arn": ALICE,
            "accountId": "123456789012",
            "userName": "alice",
        },
        "resources": resources
        if resources is not None
        else [{"ARN": OBJECT_ARN, "type": "AWS::S3::Object"}],
    }
    raw.update(overrides)
    return normalize_event(raw)


def make_policy(*events):
    evidence = build_evidence(events)
    return evidence, build_policy(evidence, ALICE)


def test_observed_permission_generates_clean_iam_policy():
    evidence, draft = make_policy(event("HeadObject", "s3.amazonaws.com", event_id="e-head"))

    document = policy_to_dict(draft)
    assert document is not None
    assert set(document) == {"Version", "Statement"}
    assert document["Version"] == "2012-10-17"
    assert document["Statement"] == [
        {
            "Sid": "ObservedS3GetObject",
            "Effect": "Allow",
            "Action": ["s3:GetObject"],
            "Resource": [OBJECT_ARN],
        }
    ]
    assert set(document["Statement"][0]) == {"Sid", "Effect", "Action", "Resource"}
    assert draft.has_deployable_policy is True
    assert draft.decisions[0].included is True
    assert draft.decisions[0].event_id == "e-head"
    assert evidence.recommendations[0].mapping_source


def test_inferred_missing_arn_is_excluded_not_wildcarded():
    _, draft = make_policy(event("GetObject", "s3.amazonaws.com", resources=[]))
    assert draft.has_deployable_policy is False
    assert policy_to_dict(draft) is None
    decision = draft.decisions[0]
    assert decision.included is False
    assert decision.status == "inferred_needs_review"
    assert "No resource ARN observed" in decision.reason
    assert any("No eligible observed permissions" in warning for warning in draft.warnings)


def test_denied_unsupported_and_failed_events_are_explicitly_excluded():
    events = [
        event("GetObject", "s3.amazonaws.com", eventID="denied", errorCode="AccessDenied"),
        event("RunInstances", "ec2.amazonaws.com", eventID="unmapped"),
        event("GetObject", "s3.amazonaws.com", eventID="failed", errorCode="NoSuchKey"),
        event("TransactWriteItems", "dynamodb.amazonaws.com", eventID="unresolved", resources=[{"ARN": TABLE_ARN}]),
    ]
    evidence, draft = make_policy(*events)
    assert evidence.recommendations == ()
    assert draft.has_deployable_policy is False
    by_id = {decision.event_id: decision for decision in draft.decisions}
    assert by_id["denied"].status == "denied"
    assert by_id["denied"].included is False
    assert by_id["unmapped"].status == "unmapped"
    assert by_id["unmapped"].included is False
    assert by_id["failed"].status == "error"
    assert by_id["failed"].included is False
    assert by_id["unresolved"].status == "insufficient_evidence"
    assert by_id["unresolved"].included is False


def test_mixed_principal_evidence_cannot_enter_policy():
    report = build_evidence(
        [
            event("GetObject", "s3.amazonaws.com", event_id="alice"),
            event(
                "GetObject",
                "s3.amazonaws.com",
                event_id="bob",
                identity={"type": "IAMUser", "arn": "arn:aws:iam::123456789012:user/bob"},
            ),
        ]
    )
    draft = build_policy(report, ALICE)
    assert [d.action for d in draft.included_decisions] == ["s3:GetObject"]
    assert any(
        d.event_id == "bob" and not d.included for d in draft.decisions
    )


def test_required_wildcard_actions_are_allowed_only_when_verified():
    for name, source, action, resource in [
        ("ListBuckets", "s3.amazonaws.com", "s3:ListAllMyBuckets", "*"),
        ("ListTables", "dynamodb.amazonaws.com", "dynamodb:ListTables", "*"),
        ("ListQueues", "sqs.amazonaws.com", "sqs:ListQueues", "*"),
    ]:
        _, draft = make_policy(event(name, source, resources=[]))
        document = policy_to_dict(draft)
        assert document is not None
        statement = document["Statement"][0]
        assert statement["Action"] == [action]
        assert statement["Resource"] == [resource]
        assert "Resource '*'" in draft.decisions[0].reason

    # GetObject does not require '*' and must never fall back to it.
    _, get_draft = make_policy(event("GetObject", "s3.amazonaws.com", resources=[]))
    assert policy_to_dict(get_draft) is None


def test_resource_type_specific_scoping():
    # Bucket-level action rejects an object ARN.
    _, bad_list = make_policy(event("ListObjectsV2", "s3.amazonaws.com"))
    assert bad_list.has_deployable_policy is False
    assert any("not valid for this action" in d.reason for d in bad_list.decisions)

    # Object-level action rejects bucket ARN.
    _, bad_get = make_policy(
        event("GetObject", "s3.amazonaws.com", resources=[{"ARN": BUCKET_ARN}])
    )
    assert bad_get.has_deployable_policy is False
    assert any("not valid for this action" in d.reason for d in bad_get.decisions)

    # Bucket action accepts bucket ARN.
    _, good_list = make_policy(
        event("ListObjectsV2", "s3.amazonaws.com", resources=[{"ARN": BUCKET_ARN}])
    )
    assert good_list.has_deployable_policy is True

    # DynamoDB Query accepts table and index ARNs.
    _, query = make_policy(
        event(
            "Query",
            "dynamodb.amazonaws.com",
            resources=[{"ARN": TABLE_ARN}, {"ARN": INDEX_ARN}],
        )
    )
    statement = policy_to_dict(query)["Statement"][0]
    assert statement["Action"] == ["dynamodb:Query"]
    assert statement["Resource"] == sorted([TABLE_ARN, INDEX_ARN])

    # Wildcard resource ARN is rejected.
    _, wildcard = make_policy(
        event("GetObject", "s3.amazonaws.com", resources=[{"ARN": "arn:aws:s3:::bucket/*"}])
    )
    assert wildcard.has_deployable_policy is False


def test_triggered_conditional_dependency_excludes_recommendation():
    _, kms_put = make_policy(
        event(
            "PutObject",
            "s3.amazonaws.com",
            requestParameters={"x-amz-server-side-encryption": "aws:kms"},
        )
    )
    assert kms_put.has_deployable_policy is False
    decision = kms_put.decisions[0]
    assert decision.included is False
    assert "kms:GenerateDataKey" in decision.reason
    assert "Unresolved mandatory dependency" in " ".join(decision.warnings)

    # Plain PutObject without a conditional trigger is still eligible.
    _, plain_put = make_policy(event("PutObject", "s3.amazonaws.com"))
    assert plain_put.has_deployable_policy is True


def test_alternative_mapping_uses_versioned_action():
    _, draft = make_policy(
        event(
            "GetObject",
            "s3.amazonaws.com",
            requestParameters={"versionId": "v1"},
        )
    )
    statement = policy_to_dict(draft)["Statement"][0]
    assert statement["Action"] == ["s3:GetObjectVersion"]
    assert statement["Resource"] == [OBJECT_ARN]


def test_deduplication_and_deterministic_sorting():
    events = [
        event(
            "GetObject",
            "s3.amazonaws.com",
            event_id="e2",
            resources=[{"ARN": "arn:aws:s3:::zeta/object"}],
        ),
        event(
            "SendMessage",
            "sqs.amazonaws.com",
            event_id="e3",
            resources=[{"ARN": QUEUE_ARN}],
        ),
        event(
            "GetObject",
            "s3.amazonaws.com",
            event_id="e1",
            resources=[{"ARN": "arn:aws:s3:::alpha/object"}],
        ),
        event(
            "GetObject",
            "s3.amazonaws.com",
            event_id="e4",
            resources=[{"ARN": "arn:aws:s3:::alpha/object"}],
        ),
    ]
    _, draft = make_policy(*events)
    document = policy_to_dict(draft)
    assert [s["Action"] for s in document["Statement"]] == [
        ["s3:GetObject"],
        ["sqs:SendMessage"],
    ]
    get_statement = document["Statement"][0]
    assert get_statement["Resource"] == [
        "arn:aws:s3:::alpha/object",
        "arn:aws:s3:::zeta/object",
    ]
    assert len(draft.included_decisions) == 4


def test_copy_object_roles_resolved_from_request_parameters():
    source = "arn:aws:s3:::source-bucket/key"
    destination = "arn:aws:s3:::dest-bucket/key"
    _, draft = make_policy(
        event(
            "CopyObject",
            "s3.amazonaws.com",
            resources=[{"ARN": destination}, {"ARN": source}],
            requestParameters={
                "bucketName": "dest-bucket",
                "key": "key",
                "x-amz-copy-source": "/source-bucket/key",
            },
        )
    )
    document = policy_to_dict(draft)
    assert document is not None
    by_action = {s["Action"][0]: s["Resource"] for s in document["Statement"]}
    assert by_action == {"s3:PutObject": [destination], "s3:GetObject": [source]}


def test_condition_evidence_is_preserved():
    evidence, draft = make_policy(
        event(
            "PutObject",
            "s3.amazonaws.com",
            requestParameters={"x-amz-server-side-encryption": "aws:kms"},
        )
    )
    rec = evidence.recommendations[0]
    assert rec.unresolved_dependencies == ("kms:GenerateDataKey",)
    assert any("server-side-encryption=aws:kms" in item for item in rec.condition_evidence)
    assert draft.has_deployable_policy is False


def test_policy_coverage_check_and_simulation_requests():
    _, draft = make_policy(
        event("GetObject", "s3.amazonaws.com"),
        event("SendMessage", "sqs.amazonaws.com", resources=[{"ARN": QUEUE_ARN}]),
    )
    coverage = check_policy_coverage(draft)
    assert coverage.ok is True
    assert coverage.missing_coverage == ()
    assert coverage.overbroad_grants == ()

    requests = simulation_requests(draft)
    positives = [r for r in requests if r.expected == "allowed"]
    negatives = [r for r in requests if r.expected == "denied"]
    assert {(r.action, r.resource) for r in positives} == {
        ("s3:GetObject", OBJECT_ARN),
        ("sqs:SendMessage", QUEUE_ARN),
    }
    assert len(negatives) == 2
    assert all(r.action not in {"s3:GetObject", "sqs:SendMessage"} for r in negatives)


def test_ambiguous_source_destination_roles_are_excluded():
    source = "arn:aws:s3:::source-bucket/key"
    destination = "arn:aws:s3:::dest-bucket/key"
    _, draft = make_policy(
        event(
            "CopyObject",
            "s3.amazonaws.com",
            resources=[{"ARN": source}, {"ARN": destination}],
        )
    )
    assert draft.has_deployable_policy is False
    assert all("cannot attribute source/destination" in d.reason for d in draft.decisions)
    assert len(draft.decisions) == 2


def test_sensitive_action_is_flagged_in_policy_decision_and_review():
    evidence, draft = make_policy(
        event("DeleteBucket", "s3.amazonaws.com", event_id="del-1", resources=[{"ARN": BUCKET_ARN}])
    )
    assert draft.has_deployable_policy is True
    assert draft.decisions[0].sensitive is True
    filtered = filter_events(evidence_events(evidence), ALICE, 30, REFERENCE)
    review = render_review_markdown(evidence, draft, filter_result=filtered)
    assert "# Byaku Review" in review
    assert "Sensitive: yes - manual review required" in review
    assert "del-1" in review


def evidence_events(evidence):
    # Only used for constructing a FilterResult in review rendering tests.
    return [event("DeleteBucket", "s3.amazonaws.com", event_id="del-1", resources=[{"ARN": BUCKET_ARN}])]


def test_review_markdown_contains_window_events_exclusions_and_limits(tmp_path):
    events = [
        event("GetObject", "s3.amazonaws.com", event_id="evt-ok"),
        event("GetObject", "s3.amazonaws.com", event_id="evt-denied", errorCode="AccessDenied"),
        event("RunInstances", "ec2.amazonaws.com", event_id="evt-unknown"),
    ]
    evidence = build_evidence(events)
    draft = build_policy(evidence, ALICE)
    filtered = filter_events(events, ALICE, 30, REFERENCE)
    review = render_review_markdown(evidence, draft, filter_result=filtered)

    assert f"Principal: `{ALICE}`" in review
    assert "Analysis window (UTC)" in review
    assert "evt-ok" in review
    assert "evt-denied" in review
    assert "evt-unknown" in review
    assert "## Denied requests" in review
    assert "Coverage limitations" in review
    assert "SCPs, permissions boundaries" in review


def test_review_reports_no_deployable_policy_safely(tmp_path):
    evidence = build_evidence([])
    draft = build_policy(evidence, ALICE)
    filtered = filter_events([], ALICE, 30, REFERENCE)
    review = render_review_markdown(evidence, draft, filter_result=filtered)

    assert "No deployable policy was generated" in review
    assert "insufficient evidence" in " ".join(review.split()).lower()
    assert policy_to_dict(draft) is None
    assert write_policy_json(draft, tmp_path / "policy.json") is None
    assert not (tmp_path / "policy.json").exists()


def test_policy_document_is_json_serializable():
    _, draft = make_policy(event("GetObject", "s3.amazonaws.com"))
    json.dumps(policy_to_dict(draft))
