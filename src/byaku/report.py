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
from urllib.parse import unquote

from byaku.cloudtrail import CloudTrailEvent
from byaku.permissions import (
    condition_evidence_for,
    resolve_event,
    triggered_conditional_actions,
)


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
    unresolved_dependencies: tuple[str, ...] = ()
    condition_evidence: tuple[str, ...] = ()
    scoped_resources: tuple[str, ...] = ()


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


def _resolve_role_resources(
    event: CloudTrailEvent, resources: tuple[str, ...], role: str | None
) -> tuple[str, ...]:
    """Resolve source/destination resources for S3 CopyObject when possible."""
    if not role or len(resources) <= 1:
        return resources
    if event.event_name != "CopyObject" or role not in {"source", "destination"}:
        return resources
    params = event.request_parameters or {}
    lowered = {str(key).lower(): value for key, value in params.items()}

    def param(*names: str) -> str | None:
        for name in names:
            value = lowered.get(name.lower())
            if isinstance(value, str) and value.strip():
                return value.strip()
        return None

    def resource_suffix(arn: str) -> str:
        parts = arn.split(":", 5)
        return parts[-1].lstrip("/") if len(parts) == 6 else arn.lstrip("/")

    if role == "source":
        copy_source = param("x-amz-copy-source", "copySource")
        if not copy_source:
            return resources
        target = unquote(copy_source.split("?", 1)[0]).lstrip("/")
        matches = tuple(arn for arn in resources if resource_suffix(arn) == target)
        if len(matches) == 1:
            return matches
        return resources

    bucket = param("bucketName", "bucket")
    key = param("key")
    if not bucket or not key:
        return resources
    target = f"{bucket}/{key}"
    matches = tuple(arn for arn in resources if resource_suffix(arn) == target)
    if len(matches) == 1:
        return matches
    return resources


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
        triggered = triggered_conditional_actions(event, mapping)
        for action_name in resolution.recommended_actions:
            action_info = actions_by_name.get(action_name)
            resource_less_action = action_info is not None and not action_info.resource_types
            action_warnings = list(resolution.warnings)
            if not has_resources and not resource_less_action:
                action_warnings.append(
                    "No resource ARN observed; permission cannot be scoped and needs manual "
                    "review (no wildcard resource was substituted)."
                )
            if resource_less_action:
                action_warnings.append(
                    "Verified action has no resource-level IAM support; Resource '*' is "
                    "required by AWS documentation."
                )
            if not principal_known:
                action_warnings.append(
                    "Principal attribution is ambiguous or unresolved; recommendation needs "
                    "manual review."
                )
            role = action_info.resource_role if action_info else None
            applicable_triggered = tuple(
                condition
                for condition in triggered
                if condition.resource_role in (None, role) or role is None
            )
            unresolved_dependencies = tuple(
                dict.fromkeys(condition.action for condition in applicable_triggered)
            )
            condition_evidence = condition_evidence_for(event, applicable_triggered)
            for dependency in unresolved_dependencies:
                action_warnings.append(
                    f"Unresolved mandatory dependency {dependency}; excluded from automatic "
                    "policy grants."
                )
            scoped_resources = _resolve_role_resources(
                event, base["resources"], role
            )
            resource_requirement_met = has_resources or resource_less_action
            recommendation_status = (
                "observed"
                if resource_requirement_met and principal_known
                else "inferred_needs_review"
            )
            recommendations.append(
                RecommendationEvidence(
                    **base,
                    action=action_name,
                    mapping_source=mapping.sources,
                    succeeded=True,
                    access_level=action_info.access_level if action_info else None,
                    resource_types=action_info.resource_types if action_info else (),
                    resource_role=role,
                    sensitive=(
                        mapping.is_sensitive
                        or (action_info.is_sensitive if action_info else False)
                    ),
                    warnings=_dedupe(action_warnings),
                    status=recommendation_status,
                    unresolved_dependencies=unresolved_dependencies,
                    condition_evidence=condition_evidence,
                    scoped_resources=scoped_resources,
                )
            )
            recommendations_count += 1

        # Include warnings even when they are shared across multiple actions.
        if recommendations_count:
            for warning in resolution.warnings:
                report_warnings.append(f"{event_label}: {warning}")
            all_actions_need_resources = all(
                actions_by_name.get(name) is not None and bool(actions_by_name[name].resource_types)
                for name in resolution.recommended_actions
            )
            if not has_resources and all_actions_need_resources:
                report_warnings.append(
                    f"{event_label}: No resource ARN observed; permission cannot be scoped "
                    "and needs manual review (no wildcard resource was substituted)."
                )
            if not has_resources and not all_actions_need_resources:
                report_warnings.append(
                    f"{event_label}: Verified action has no resource-level IAM support; "
                    "Resource '*' is required by AWS documentation."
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


def evidence_to_dict(
    report: EvidenceReport,
    validation: Any | None = None,
    simulation: Any | None = None,
    coverage: Any | None = None,
) -> dict[str, Any]:
    """Convert an EvidenceReport into JSON-serializable data."""
    data = {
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
    if validation is not None:
        data["policy_validation"] = _jsonable(asdict(validation))
    if simulation is not None:
        data["policy_simulation"] = _jsonable(asdict(simulation))
    if coverage is not None:
        data["policy_coverage"] = _jsonable(asdict(coverage))
    return data


def write_evidence_json(
    report: EvidenceReport,
    path: str | Path,
    validation: Any | None = None,
    simulation: Any | None = None,
    coverage: Any | None = None,
) -> Path:
    """Write an evidence report to a UTF-8 JSON file."""
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(
            evidence_to_dict(
                report,
                validation=validation,
                simulation=simulation,
                coverage=coverage,
            ),
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return output_path


def _format_iso(value: datetime | None) -> str:
    if value is None:
        return "unknown"
    return value.astimezone(UTC).isoformat()


def _format_resources(resources: tuple[str, ...]) -> str:
    if not resources:
        return "(none observed)"
    return ", ".join(f"`{resource}`" for resource in resources)


def render_review_markdown(
    report: EvidenceReport,
    draft: Any,
    filter_result: Any | None = None,
    validation: Any | None = None,
    simulation: Any | None = None,
    coverage: Any | None = None,
) -> str:
    """Render a human-readable review.md with provenance and coverage limits."""
    lines: list[str] = ["# Byaku Review", "", "## Analysis", ""]
    lines.append(f"- Principal: `{draft.principal_arn}`")
    if filter_result is not None:
        lines.append(
            f"- Analysis window (UTC): `{_format_iso(filter_result.window_start)}` to "
            f"`{_format_iso(filter_result.reference_time)}` "
            f"(last {filter_result.days} day(s))"
        )
        lines.append(
            f"- Events considered: {len(filter_result.events)} in scope of "
            f"{filter_result.total_events} total"
        )
        excluded_filtered = (
            filter_result.excluded_other_principal
            + filter_result.excluded_ambiguous
            + filter_result.excluded_outside_window
            + filter_result.excluded_future
        )
        if excluded_filtered:
            lines.append(f"- Events excluded before evidence collection: {excluded_filtered}")
    lines.append(f"- Review generated at (UTC): `{_format_iso(report.generated_at)}`")
    lines.append(f"- Included policy statements: {len(draft.statements)}")
    included_decisions = list(draft.included_decisions)
    excluded_decisions = list(draft.excluded_decisions)
    lines.append(f"- Included evidence records: {len(included_decisions)}")
    lines.append(f"- Excluded evidence records: {len(excluded_decisions)}")
    lines.append("")

    lines.append("## Included permissions")
    lines.append("")
    if not draft.has_deployable_policy:
        lines.append(
            "No deployable policy was generated. No eligible observed permissions passed the "
            "verified mapping, principal, resource scoping, and dependency checks."
        )
        lines.append("")
    else:
        grouped: dict[str, list[Any]] = {}
        for decision in included_decisions:
            grouped.setdefault(decision.action, []).append(decision)
        for action in sorted(grouped):
            records = grouped[action]
            resources = sorted({r for record in records for r in record.resources})
            event_ids = sorted(
                {record.event_id for record in records if record.event_id}
            )
            operations = sorted({record.observed_operation for record in records})
            sources = sorted(
                {source for record in records for source in record.mapping_source}
            )
            sensitive = any(record.sensitive for record in records)
            lines.append(f"### `{action}`")
            lines.append("")
            lines.append(f"- Resources: {_format_resources(tuple(resources))}")
            lines.append(
                "- Evidence event IDs: "
                + (", ".join(f"`{event_id}`" for event_id in event_ids) or "(none)")
            )
            lines.append(
                "- Observed operations: " + ", ".join(f"`{op}`" for op in operations)
            )
            lines.append(f"- Sensitive: {'yes - manual review required' if sensitive else 'no'}")
            if sources:
                lines.append("- Mapping sources: " + ", ".join(sources))
            lines.append("")

    lines.append("## Excluded permissions and operations")
    lines.append("")
    non_denied = [d for d in excluded_decisions if d.status != "denied"]
    if not non_denied:
        lines.append("None.")
    else:
        for decision in non_denied:
            label = decision.action or decision.observed_operation
            event_label = decision.event_id or "unknown"
            lines.append(
                f"- `{label}` — status `{decision.status}`; operation "
                f"`{decision.observed_operation}`; event `{event_label}`; "
                f"resources: {_format_resources(decision.resources)}; "
                f"sensitive: {'yes' if decision.sensitive else 'no'}; "
                f"reason: {decision.reason}"
            )
    lines.append("")

    lines.append("## Denied requests")
    lines.append("")
    denied = [d for d in excluded_decisions if d.status == "denied"]
    if not denied:
        lines.append("None.")
    else:
        lines.append(
            "Denied requests are reported separately and are not treated as required permissions."
        )
        lines.append("")
        for decision in denied:
            event_label = decision.event_id or "unknown"
            lines.append(
                f"- `{decision.observed_operation}` — event `{event_label}`; "
                f"principal: `{decision.principal or 'unresolved/ambiguous'}`; "
                f"resources: {_format_resources(decision.resources)}; "
                f"reason: {decision.reason}"
            )
    lines.append("")

    lines.append("## AWS IAM Access Analyzer validation")
    lines.append("")
    if validation is None:
        lines.append(
            "Not requested (offline mode). No live AWS API validation was performed."
        )
    elif validation.status == "not_run":
        lines.append(f"Not run: {validation.error or 'validation was skipped.'}")
    elif validation.status == "failed":
        lines.append(
            "Validation failed to run: "
            f"{validation.error or 'unknown error'}. The generated policy was NOT validated."
        )
    elif validation.status == "passed":
        lines.append(
            "Passed: AWS IAM Access Analyzer returned no findings. This does not prove the "
            "policy is sufficient for the workload."
        )
    else:
        if getattr(validation, "has_errors", False):
            lines.append(
                "NOT DEPLOYABLE: Access Analyzer returned ERROR finding(s). Findings do not "
                "prove policy sufficiency."
            )
        else:
            lines.append(
                f"Findings ({len(validation.findings)}): Access Analyzer reported the following "
                "issues. Findings do not prove policy sufficiency."
            )
        lines.append("")
        for finding in validation.findings:
            link = (
                f" ({finding.learn_more_link})" if finding.learn_more_link else ""
            )
            lines.append(
                f"- [{finding.finding_type}] `{finding.issue_code}`: {finding.message}{link}"
            )
    lines.append("")

    lines.append("## AWS IAM policy simulation")
    lines.append("")
    if simulation is None:
        lines.append("Not requested (offline mode). No live IAM simulation was performed.")
    elif simulation.status == "not_run":
        lines.append(f"Not run: {simulation.error or 'simulation was skipped.'}")
    elif simulation.status == "failed":
        lines.append(
            "Simulation failed to run: "
            f"{simulation.error or 'unknown error'}. The policy behavior was NOT simulated."
        )
    elif simulation.status == "passed":
        lines.append(
            f"Passed: all {len(simulation.checks)} simulation check(s) matched expected "
            "allow/deny behavior. This does not prove runtime sufficiency."
        )
    else:
        failed = getattr(simulation, "failed_checks", ())
        lines.append(
            f"Findings: {len(failed)} of {len(simulation.checks)} simulation check(s) did not "
            "match expected behavior."
        )
        lines.append("")
        for check in simulation.checks:
            status = "PASS" if check.passed else "FAIL"
            error = f"; error: {check.error}" if check.error else ""
            lines.append(
                f"- [{status}] `{check.action}` on `{check.resource}` expected "
                f"`{check.expected}`, got `{check.decision}`{error}"
            )
    lines.append("")

    lines.append("## Policy coverage check")
    lines.append("")
    if coverage is None:
        lines.append("Coverage check was not recorded.")
    elif coverage.ok:
        lines.append(
            "Passed: every included evidence item is covered by the policy, and every policy "
            "grant is backed by included evidence."
        )
    else:
        lines.append("FAILED: policy and evidence do not match exactly.")
        for item in coverage.missing_coverage:
            lines.append(f"- Missing coverage: `{item}`")
        for item in coverage.overbroad_grants:
            lines.append(f"- Overbroad grant: `{item}`")
    lines.append("")

    lines.append("## Coverage limitations")
    lines.append("")
    coverage: list[str] = [f"- {warning}" for warning in report.warnings]
    if filter_result is not None:
        coverage.extend(f"- {warning}" for warning in filter_result.warnings)
    coverage.append(
        "- This is a draft based only on exported CloudTrail events. CloudTrail coverage may be "
        "incomplete; absence of an event does not prove a permission is unnecessary."
    )
    coverage.append(
        "- Effective access can also depend on SCPs, permissions boundaries, resource policies, "
        "VPC endpoints, and KMS key policies not visible in these logs."
    )
    lines.extend(dict.fromkeys(coverage))
    lines.append("")

    return "\n".join(lines)


def write_review_markdown(
    report: EvidenceReport,
    draft: Any,
    path: str | Path,
    filter_result: Any | None = None,
    validation: Any | None = None,
    simulation: Any | None = None,
    coverage: Any | None = None,
) -> Path:
    """Write review.md to disk."""
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        render_review_markdown(
            report,
            draft,
            filter_result=filter_result,
            validation=validation,
            simulation=simulation,
            coverage=coverage,
        ),
        encoding="utf-8",
    )
    return output_path
