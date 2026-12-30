import json
from pathlib import Path

import pytest

from byaku.cloudtrail import normalize_event
from byaku.permissions import (
    MappingError,
    load_catalog,
    lookup_mapping,
    parse_catalog,
    resolve_event,
)


def event(name: str, source: str, **overrides):
    raw = {
        "eventID": "e1",
        "eventTime": "2026-12-01T12:00:00Z",
        "eventName": name,
        "eventSource": source,
        "userIdentity": {
            "type": "IAMUser",
            "arn": "arn:aws:iam::123456789012:user/alice",
        },
    }
    raw.update(overrides)
    return normalize_event(raw)


def test_catalog_loads_and_covers_three_services():
    catalog = load_catalog()
    assert catalog.schema_version == 1
    assert set(catalog.services) == {
        "s3.amazonaws.com",
        "dynamodb.amazonaws.com",
        "sqs.amazonaws.com",
    }
    assert len(catalog.mappings) >= 30
    for mapping in catalog.mappings.values():
        assert mapping.sources
        assert all(url.startswith("https://docs.aws.amazon.com/") for url in mapping.sources)
        assert mapping.notes
        assert all("*" not in action for action in mapping.all_actions)


def test_s3_mismatches_are_modeled():
    head = lookup_mapping("s3.amazonaws.com", "HeadObject")
    assert head is not None
    assert head.required_actions == ("s3:GetObject",)
    assert "s3:HeadObject" not in head.all_actions
    assert "no s3:HeadObject" in " ".join(head.notes)

    listing = lookup_mapping("s3.amazonaws.com", "ListObjectsV2")
    assert listing is not None
    assert listing.required_actions == ("s3:ListBucket",)
    assert "s3:ListObjectsV2" not in listing.all_actions

    copy = lookup_mapping("s3.amazonaws.com", "CopyObject")
    assert copy is not None
    assert copy.required_actions == ("s3:GetObject", "s3:PutObject")
    assert "s3:CopyObject" not in copy.all_actions
    roles = {a.action: a.resource_role for a in copy.actions if a.action in copy.required_actions}
    assert roles == {"s3:GetObject": "source", "s3:PutObject": "destination"}

    for operation in ("CreateMultipartUpload", "UploadPart", "CompleteMultipartUpload"):
        mapping = lookup_mapping("s3.amazonaws.com", operation)
        assert mapping is not None
        assert mapping.required_actions == ("s3:PutObject",)
        assert "s3:" + operation not in mapping.all_actions


def test_s3_version_alternative_uses_request_parameter():
    without_version = resolve_event(event("GetObject", "s3.amazonaws.com"))
    assert without_version.recommended_actions == ("s3:GetObject",)

    with_version = resolve_event(
        event("GetObject", "s3.amazonaws.com", requestParameters={"versionId": "abc"})
    )
    assert with_version.recommended_actions == ("s3:GetObjectVersion",)

    delete_version = resolve_event(
        event("DeleteObject", "s3.amazonaws.com", requestParameters={"versionId": "abc"})
    )
    assert delete_version.recommended_actions == ("s3:DeleteObjectVersion",)


def test_s3_conditionals_and_sensitivity():
    put = resolve_event(event("PutObject", "s3.amazonaws.com"))
    assert put.recommended_actions == ("s3:PutObject",)
    assert any("s3:PutObjectAcl" in warning for warning in put.warnings)
    assert any("kms:GenerateDataKey" in warning for warning in put.warnings)
    assert put.sensitive is False

    delete_bucket = resolve_event(event("DeleteBucket", "s3.amazonaws.com"))
    assert delete_bucket.recommended_actions == ("s3:DeleteBucket",)
    assert delete_bucket.sensitive is True


def test_sqs_batch_and_multi_action_mappings():
    send_batch = lookup_mapping("sqs.amazonaws.com", "SendMessageBatch")
    assert send_batch is not None
    assert send_batch.required_actions == ("sqs:SendMessage",)
    assert "sqs:SendMessageBatch" not in send_batch.all_actions

    delete_batch = lookup_mapping("sqs.amazonaws.com", "DeleteMessageBatch")
    assert delete_batch is not None
    assert delete_batch.required_actions == ("sqs:DeleteMessage",)

    change_batch = lookup_mapping("sqs.amazonaws.com", "ChangeMessageVisibilityBatch")
    assert change_batch is not None
    assert change_batch.required_actions == ("sqs:ChangeMessageVisibility",)

    move = lookup_mapping("sqs.amazonaws.com", "StartMessageMoveTask")
    assert move is not None
    assert set(move.required_actions) >= {
        "sqs:StartMessageMoveTask",
        "sqs:ReceiveMessage",
        "sqs:DeleteMessage",
        "sqs:GetQueueAttributes",
        "sqs:SendMessage",
    }

    list_queues = lookup_mapping("sqs.amazonaws.com", "ListQueues")
    assert list_queues is not None
    assert list_queues.actions[0].resource_types == ()
    assert "*" in " ".join(list_queues.notes)


def test_dynamodb_mismatches_and_transactions():
    transact_get = lookup_mapping("dynamodb.amazonaws.com", "TransactGetItems")
    assert transact_get is not None
    assert transact_get.required_actions == ("dynamodb:GetItem",)
    assert "dynamodb:TransactGetItems" not in transact_get.all_actions

    transact_write = lookup_mapping("dynamodb.amazonaws.com", "TransactWriteItems")
    assert transact_write is not None
    assert transact_write.required_actions == ()
    assert {a.action for a in transact_write.conditional_actions} == {
        "dynamodb:ConditionCheckItem",
        "dynamodb:DeleteItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
    }

    resolved = resolve_event(event("TransactWriteItems", "dynamodb.amazonaws.com"))
    assert resolved.status == "mapped"
    assert resolved.recommended_actions == ()
    assert any("No unconditional IAM action" in warning for warning in resolved.warnings)

    query = lookup_mapping("dynamodb.amazonaws.com", "Query")
    assert query is not None
    assert query.actions[0].resource_types == ("table", "index")


def test_denied_and_error_events_never_recommend_actions():
    denied = resolve_event(
        event("GetObject", "s3.amazonaws.com", errorCode="AccessDenied")
    )
    assert denied.status == "denied"
    assert denied.recommended_actions == ()
    assert denied.mapping is None

    failed = resolve_event(event("GetObject", "s3.amazonaws.com", errorCode="NoSuchKey"))
    assert failed.status == "error"
    assert failed.recommended_actions == ()


def test_unknown_operation_is_unmapped_not_guessed():
    resolved = resolve_event(event("GetObject", "ec2.amazonaws.com"))
    assert resolved.status == "unmapped"
    assert resolved.recommended_actions == ()
    assert "No verified mapping" in resolved.warnings[0]

    unknown_s3 = resolve_event(event("SomeFutureAction", "s3.amazonaws.com"))
    assert unknown_s3.status == "unmapped"
    assert unknown_s3.recommended_actions == ()


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(schema_version=2),
        lambda d: d["services"]["s3.amazonaws.com"]["operations"]["GetObject"].update(
            actions=[{"action": "s3:*", "requirement": "required"}]
        ),
        lambda d: d["services"]["s3.amazonaws.com"]["operations"]["GetObject"].update(
            sources=["missing_source"]
        ),
        lambda d: d["services"]["s3.amazonaws.com"]["operations"]["GetObject"].update(
            actions=[
                {
                    "action": "s3:GetObjectVersion",
                    "requirement": "alternative",
                    "replaces": "s3:Missing",
                }
            ]
        ),
    ],
)
def test_invalid_mapping_data_rejected(mutate):
    data = json.loads(
        (Path(__file__).parents[1] / "src/byaku/data/aws_mappings.json").read_text(
            encoding="utf-8"
        )
    )
    mutate(data)
    with pytest.raises(MappingError):
        parse_catalog(data)
