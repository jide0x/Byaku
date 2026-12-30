"""Evidence collection and serialization for Byaku.

Every recommended IAM action keeps provenance back to the observed CloudTrail
event, the IAM mapping documentation that justified it, and the success state.
Denied requests are collected separately and never become recommendations.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from byaku.cloudtrail import CloudTrailEvent
from byaku.permissions import resolve_event


@dataclass(frozen=True)
class RecommendationEvidence:
    """Evidence supporting one recommended IAM action."""

    action: str
    principal: str | None
    principal_arn_observed: str | None
    principal_attribution_status: str
    observed_operation: str
    event_source: str
    resources: tuple[str, ...]
    event_id: str | None
    event_time: datetime
    mapping_source: tuple[str, ...]
    succeeded: bool
    access_level: str | None = None
    resource_types: tuple[str, ...] = ()
    resource_role: str | None = None
    sensitive: bool = False
    warnings: tuple[str, ...] = ()
    principal_attribution_note: str | None = None
    status: str = "observed"


@dataclass(frozen=True)
class DeniedRequestEvidence:
    """A denied CloudTrail request, kept separate from recommendations."""

    principal: str | None
    principal_arn_observed: str | None
    principal_attribution_status: str
    observed_operation: str
    event_source: str
    resources: tuple[str, ...]
    event_id: str | None
    event_time: datetime
    error_code: str | None
    error_message: str | None
    succeeded: bool = False
    principal_attribution_note: str | None = None
    status: str = "denied"


@dataclass(frozen=True)
class FailedRequestEvidence:
    """A failed (non-denied) CloudTrail request."""

    principal: str | None
    principal_arn_observed: str | None
    principal_attribution_status: str
    observed_operation: str
    event_source: str
    resources: tuple[str, ...]
    event_id: str | None
    event_time: datetime
    error_code: str | None
    error_message: str | None
    succeeded: bool = False
    principal_attribution_note: str | None = None
    status: str = "error"


@dataclass(frozen=True)
class UnmappedOperationEvidence:
    """A successful operation with no verified mapping; never guessed."""

    principal: str | None
    principal_arn_observed: str | None
    principal_attribution_status: str
    observed_operation: str
    event_source: str
    resources: tuple[str, ...]
    event_id: str | None
    event_time: datetime
    succeeded: bool
    warnings: tuple[str, ...] = ()
    principal_attribution_note: str | None = None
    status: str = "unmapped"


@dataclass(frozen=True)
class UnresolvedOperationEvidence:
    """A mapped operation with no unconditional recommended action yet."""

    principal: str | None
    principal_arn_observed: str | None
    principal_attribution_status: str
    observed_operation: str
    event_source: str
    resources: tuple[str, ...]
    event_id: str | None
    event_time: datetime
    mapping_source: tuple[str, ...]
    succeeded: bool
    warnings: tuple[str, ...] = ()
    principal_attribution_note: str | None = None
    status: str = "insufficient_evidence"


@dataclass(frozen=True)
class EvidenceReport:
    """Machine-readable evidence report for a set of CloudTrail events."""

    generated_at: datetime
    recommendations: tuple[RecommendationEvidence, ...]
    denied_requests: tuple[DeniedRequestEvidence, ...]
    failed_requests: tuple[FailedRequestEvidence, ...]
    unmapped_operations: tuple[UnmappedOperationEvidence, ...]
    unresolved_operations: tuple[UnresolvedOperationEvidence, ...]
    warnings: tuple[str, ...]


def _base_fields(event: CloudTrailEvent) -> dict[str, Any]:
    identity = event.identity
    return {
        "principal": identity.canonical_principal_arn,
        "principal_arn_observed": identity.arn,
        "principal_attribution_status": identity.attribution_status,
        "principal_attribution_note": identity.attribution_note,
        "observed_operation": event.event_name,
        "event_source": event.event_source,
        "resources": tuple(resource.arn for resource in event.resources if resource.arn),
        "event_id": event.event_id,
        "event_time": event.event_time,
    }


def _dedupe(items: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(items))


def build_evidence(
    events: Iterable[CloudTrailEvent],
    *,
    generated_at: datetime | None = None,
) -> EvidenceReport:
    """Collect per-recommendation and separate non-grant evidence.

    Only successful, mapped operations produce recommendations. Denied
    requests are recorded in ``denied_requests`` and never converted into
    suggested permissions.
    """
    recommendations: list[RecommendationEvidence] = []
    denied_requests: list[DeniedRequestEvidence] = []
    failed_requests: list[FailedRequestEvidence] = []
    unmapped_operations: list[UnmappedOperationEvidence] = []
    unresolved_operations: list[UnresolvedOperationEvidence] = []
    report_warnings: list[str] = []
    event_list = list(events)

    if not event_list:
        report_warnings.append(
            "No CloudTrail events were loaded; insufficient evidence to recommend permissions."
        )
    else:
        has_data_events = any(
            (event.event_category or "").lower() == "data" or event.management_event is False
            for event in event_list
        )
        report_warnings.append(
            "CloudTrail coverage may be incomplete; absence of an event does not prove a "
            "permission is unnecessary."
        )
        if not has_data_events:
            report_warnings.append(
                "No CloudTrail data events observed; S3/DynamoDB data-event logging may be "
                "incomplete, so missing data actions cannot be ruled out."
            )

    for event in event_list:
        base = _base_fields(event)
        resolution = resolve_event(event)
        event_label = event.event_id or f"{event.event_source}:{event.event_name}"

        if resolution.status == "denied":
            denied_requests.append(
                DeniedRequestEvidence(
                    **base,
                    error_code=event.error_code,
                    error_message=event.error_message,
                )
            )
            continue

        if resolution.status == "error":
            failed_requests.append(
                FailedRequestEvidence(
                    **base,
                    error_code=event.error_code,
                    error_message=event.error_message,
                )
            )
            for warning in resolution.warnings:
                report_warnings.append(f"{event_label}: {warning}")
            continue

        if resolution.status == "unmapped" or resolution.mapping is None:
            unmapped_operations.append(
                UnmappedOperationEvidence(
                    **base,
                    succeeded=True,
                    warnings=resolution.warnings,
                )
            )
            for warning in resolution.warnings:
                report_warnings.append(f"{event_label}: {warning}")
            continue

        mapping = resolution.mapping
        if not resolution.recommended_actions:
            unresolved_operations.append(
                UnresolvedOperationEvidence(
                    **base,
                    mapping_source=mapping.sources,
                    succeeded=True,
                    warnings=resolution.warnings,
                )
            )
            for warning in resolution.warnings:
                report_warnings.append(f"{event_label}: {warning}")
            continue

        actions_by_name = {action.action: action for action in mapping.actions}
        recommendations_count = 0
        has_resources = bool(base["resources"])
        principal_known = base["principal"] is not None
        for action_name in resolution.recommended_actions:
            action_info = actions_by_name.get(action_name)
            action_warnings = list(resolution.warnings)
            if not has_resources:
                action_warnings.append(
                    "No resource ARN observed; permission cannot be scoped and needs manual "
                    "review (no wildcard resource was substituted)."
                )
            if not principal_known:
                action_warnings.append(
                    "Principal attribution is ambiguous or unresolved; recommendation needs "
                    "manual review."
                )
            recommendation_status = (
                "observed" if has_resources and principal_known else "inferred_needs_review"
            )
            recommendations.append(
                RecommendationEvidence(
                    **base,
                    action=action_name,
                    mapping_source=mapping.sources,
                    succeeded=True,
                    access_level=action_info.access_level if action_info else None,
                    resource_types=action_info.resource_types if action_info else (),
                    resource_role=action_info.resource_role if action_info else None,
                    sensitive=(
                        mapping.is_sensitive
                        or (action_info.is_sensitive if action_info else False)
                    ),
                    warnings=_dedupe(action_warnings),
                    status=recommendation_status,
                )
            )
            recommendations_count += 1

        # Include warnings even when they are shared across multiple actions.
        if recommendations_count:
            for warning in resolution.warnings:
                report_warnings.append(f"{event_label}: {warning}")
            if not has_resources:
                report_warnings.append(
                    f"{event_label}: No resource ARN observed; permission cannot be scoped "
                    "and needs manual review (no wildcard resource was substituted)."
                )
            if not principal_known:
                report_warnings.append(
                    f"{event_label}: Principal attribution is ambiguous or unresolved; "
                    "recommendation needs manual review."
                )

    return EvidenceReport(
        generated_at=generated_at or datetime.now(UTC),
        recommendations=tuple(recommendations),
        denied_requests=tuple(denied_requests),
        failed_requests=tuple(failed_requests),
        unmapped_operations=tuple(unmapped_operations),
        unresolved_operations=tuple(unresolved_operations),
        warnings=_dedupe(report_warnings),
    )


def _jsonable(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat()
    if isinstance(value, (tuple, list)):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    return value


def evidence_to_dict(report: EvidenceReport) -> dict[str, Any]:
    """Convert an EvidenceReport into JSON-serializable data."""
    return {
        "schema_version": 1,
        "generated_at": _jsonable(report.generated_at),
        "recommendations": [_jsonable(asdict(item)) for item in report.recommendations],
        "denied_requests": [_jsonable(asdict(item)) for item in report.denied_requests],
        "failed_requests": [_jsonable(asdict(item)) for item in report.failed_requests],
        "unmapped_operations": [_jsonable(asdict(item)) for item in report.unmapped_operations],
        "unresolved_operations": [
            _jsonable(asdict(item)) for item in report.unresolved_operations
        ],
        "warnings": list(report.warnings),
    }


def write_evidence_json(report: EvidenceReport, path: str | Path) -> Path:
    """Write an evidence report to a UTF-8 JSON file."""
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(evidence_to_dict(report), indent=2) + "\n",
        encoding="utf-8",
    )
    return output_path
