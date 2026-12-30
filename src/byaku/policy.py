"""Conservative IAM policy draft generation from evidence records."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from byaku.permissions import lookup_mapping
from byaku.report import EvidenceReport, RecommendationEvidence


class PolicyError(ValueError):
    """Raised when policy generation inputs are invalid."""


@dataclass(frozen=True)
class PolicyDecision:
    """Include/exclude decision for one evidence item."""

    action: str | None
    included: bool
    status: str
    reason: str
    observed_operation: str
    event_source: str
    event_id: str | None
    event_time: datetime | None
    principal: str | None
    resources: tuple[str, ...]
    sensitive: bool = False
    mapping_source: tuple[str, ...] = ()
    resource_role: str | None = None
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class PolicyCoverageCheck:
    """Offline check that the policy matches its evidence exactly."""

    ok: bool
    missing_coverage: tuple[str, ...] = ()
    overbroad_grants: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "missing_coverage": list(self.missing_coverage),
            "overbroad_grants": list(self.overbroad_grants),
        }


@dataclass(frozen=True)
class SimulationRequest:
    """One expected allow/deny case for AWS IAM policy simulation."""

    action: str
    resource: str
    expected: str


@dataclass(frozen=True)
class PolicyDraft:
    """Deployable policy statements plus provenance-preserving decisions."""

    principal_arn: str
    statements: tuple[dict[str, Any], ...]
    decisions: tuple[PolicyDecision, ...]
    warnings: tuple[str, ...]

    @property
    def has_deployable_policy(self) -> bool:
        return bool(self.statements)

    @property
    def included_decisions(self) -> tuple[PolicyDecision, ...]:
        return tuple(d for d in self.decisions if d.included)

    @property
    def excluded_decisions(self) -> tuple[PolicyDecision, ...]:
        return tuple(d for d in self.decisions if not d.included)


def _excluded(
    rec: RecommendationEvidence,
    *,
    reason: str,
    status: str | None = None,
    resources: tuple[str, ...] | None = None,
    principal: str | None = None,
) -> PolicyDecision:
    return PolicyDecision(
        action=rec.action,
        included=False,
        status=status or rec.status,
        reason=reason,
        observed_operation=rec.observed_operation,
        event_source=rec.event_source,
        event_id=rec.event_id,
        event_time=rec.event_time,
        principal=rec.principal if principal is None else principal,
        resources=rec.resources if resources is None else resources,
        sensitive=rec.sensitive,
        mapping_source=rec.mapping_source,
        resource_role=rec.resource_role,
        warnings=rec.warnings,
    )


def _resource_type_for_arn(service: str, resource: str) -> str | None:
    if not resource:
        return None
    if service == "s3":
        if resource.startswith("accesspoint/"):
            rest = resource[len("accesspoint/") :]
            if not rest or rest.startswith("/"):
                return None
            if "/object/" in rest:
                name, key = rest.split("/object/", 1)
                if not name or not key:
                    return None
                return "accesspointobject"
            if "/" in rest:
                return None
            return "accesspoint"
        if "/" in resource:
            bucket, key = resource.split("/", 1)
            if not bucket or not key:
                return None
            return "object"
        return "bucket"
    if service == "dynamodb":
        if not resource.startswith("table/"):
            return None
        rest = resource[len("table/") :]
        parts = rest.split("/")
        if len(parts) == 1 and parts[0]:
            return "table"
        if len(parts) == 3 and parts[0] and parts[2]:
            if parts[1] == "index":
                return "index"
            if parts[1] == "stream":
                return "stream"
        return None
    if service == "sqs":
        if "/" in resource:
            return None
        return "queue"
    return None


def _validate_resource_arn(
    arn: str,
    *,
    action_prefix: str,
    allowed_types: tuple[str, ...],
) -> tuple[str | None, str | None]:
    if not isinstance(arn, str) or not arn.strip():
        return None, "Empty resource ARN"
    arn = arn.strip()
    if "*" in arn or "?" in arn:
        return None, f"Resource ARN contains a wildcard: {arn!r}"
    parts = arn.split(":", 5)
    if len(parts) != 6 or parts[0] != "arn":
        return None, f"Invalid ARN syntax: {arn!r}"
    _, partition, service, region, account, resource = parts
    if not partition or not service or not resource:
        return None, f"Invalid ARN: missing partition, service, or resource: {arn!r}"
    if service != action_prefix:
        return None, f"ARN service {service!r} does not match action service {action_prefix!r}"
    if service in {"sqs", "dynamodb"} and (not region or not account):
        return None, f"ARN is missing region or account: {arn!r}"

    resource_type = _resource_type_for_arn(service, resource)
    if resource_type is None:
        return None, f"Unrecognized {service} resource ARN: {arn!r}"
    if resource_type not in allowed_types:
        allowed = ", ".join(allowed_types) or "(none)"
        return (
            None,
            f"Resource type {resource_type!r} is not valid for this action (allowed: {allowed})",
        )
    return resource_type, None


def _decide_recommendation(
    rec: RecommendationEvidence, principal_arn: str
) -> tuple[PolicyDecision, tuple[str, ...] | None, bool]:
    """Return decision, validated resources (if included), and wildcard flag."""
    if rec.status != "observed":
        detail = f" Evidence warnings: {'; '.join(rec.warnings)}" if rec.warnings else ""
        return (
            _excluded(
                rec,
                reason=(
                    f"Excluded evidence status {rec.status!r}; only observed permissions are "
                    f"eligible for automatic grants.{detail}"
                ),
            ),
            None,
            False,
        )
    if not rec.succeeded:
        return _excluded(rec, reason="Event did not succeed."), None, False
    if rec.principal is None or rec.principal != principal_arn:
        observed = rec.principal or "unresolved/ambiguous"
        return (
            _excluded(
                rec,
                reason=(
                    f"Principal {observed!r} does not unambiguously match selected principal "
                    f"{principal_arn!r}."
                ),
            ),
            None,
            False,
        )
    if rec.principal_attribution_status != "resolved":
        return (
            _excluded(
                rec,
                reason=(
                    "Principal attribution is not resolved "
                    f"({rec.principal_attribution_status!r})."
                ),
            ),
            None,
            False,
        )
    if "*" in rec.action or "?" in rec.action or ":" not in rec.action:
        return _excluded(rec, reason=f"Action {rec.action!r} is not a concrete IAM action."), None, False

    mapping = lookup_mapping(rec.event_source, rec.observed_operation)
    if mapping is None:
        return (
            _excluded(rec, reason="No verified mapping exists for the observed operation."),
            None,
            False,
        )
    action_info = next((a for a in mapping.actions if a.action == rec.action), None)
    if action_info is None or action_info.requirement not in {"required", "alternative"}:
        return (
            _excluded(
                rec,
                reason=(
                    f"Action {rec.action!r} is not a verified required/alternative action for "
                    f"{rec.event_source} / {rec.observed_operation}."
                ),
            ),
            None,
            False,
        )

    if rec.unresolved_dependencies:
        deps = ", ".join(rec.unresolved_dependencies)
        return (
            _excluded(
                rec,
                reason=(
                    f"Unresolved mandatory dependency/dependencies triggered: {deps}. "
                    "Conditional grants are excluded from v0.1 automatic policy generation."
                ),
            ),
            None,
            False,
        )

    if not action_info.resource_types:
        # Verified action has no resource-level IAM support; AWS requires Resource "*".
        return (
            PolicyDecision(
                action=rec.action,
                included=True,
                status="observed",
                reason=(
                    "Included: verified action has no resource-level IAM support and therefore "
                    "requires Resource '*' by AWS documentation."
                ),
                observed_operation=rec.observed_operation,
                event_source=rec.event_source,
                event_id=rec.event_id,
                event_time=rec.event_time,
                principal=rec.principal,
                resources=("*",),
                sensitive=rec.sensitive,
                mapping_source=mapping.sources,
                resource_role=rec.resource_role,
                warnings=rec.warnings,
            ),
            ("*",),
            True,
        )

    resources = tuple(dict.fromkeys(rec.scoped_resources or rec.resources))
    if not resources:
        return (
            _excluded(
                rec,
                reason=(
                    "No resource ARN observed; permission cannot be scoped. No wildcard resource "
                    "was substituted."
                ),
            ),
            None,
            False,
        )
    if rec.resource_role and len(resources) > 1:
        return (
            _excluded(
                rec,
                reason=(
                    f"Multiple resource ARNs observed for resource role {rec.resource_role!r}; "
                    "cannot attribute source/destination scope safely."
                ),
            ),
            None,
            False,
        )

    action_prefix = rec.action.split(":", 1)[0]
    validated: list[str] = []
    for arn in resources:
        _, error = _validate_resource_arn(
            arn,
            action_prefix=action_prefix,
            allowed_types=action_info.resource_types,
        )
        if error:
            return _excluded(rec, reason=error), None, False
        validated.append(arn.strip())

    sorted_resources = tuple(sorted(set(validated)))
    return (
        PolicyDecision(
            action=rec.action,
            included=True,
            status="observed",
            reason="Included: verified observed permission with valid resource scope.",
            observed_operation=rec.observed_operation,
            event_source=rec.event_source,
            event_id=rec.event_id,
            event_time=rec.event_time,
            principal=rec.principal,
            resources=sorted_resources,
            sensitive=rec.sensitive,
            mapping_source=mapping.sources,
            resource_role=rec.resource_role,
            warnings=rec.warnings,
        ),
        sorted_resources,
        False,
    )


def _make_sid(action: str, used: set[str]) -> str:
    service, _, name = action.partition(":")
    base = "Observed" + "".join(ch for ch in service.title() if ch.isalnum()) + "".join(
        ch for ch in name if ch.isalnum()
    )
    if not base.isalnum():
        base = "ObservedPermission"
    base = base[:120]
    candidate = base
    suffix = 2
    while candidate in used:
        tail = str(suffix)
        candidate = f"{base[: 128 - len(tail)]}{tail}"
        suffix += 1
    used.add(candidate)
    return candidate


def build_policy(report: EvidenceReport, principal_arn: str) -> PolicyDraft:
    """Build a deployable policy draft and decisions from evidence records."""
    principal = principal_arn.strip()
    if not principal:
        raise PolicyError("Principal ARN cannot be empty")

    decisions: list[PolicyDecision] = []
    action_resources: dict[str, set[str]] = {}
    wildcard_actions: set[str] = set()

    for rec in report.recommendations:
        decision, resources, is_wildcard = _decide_recommendation(rec, principal)
        decisions.append(decision)
        if decision.included and decision.action and resources:
            action_resources.setdefault(decision.action, set()).update(resources)
            if is_wildcard:
                wildcard_actions.add(decision.action)

    for denied in report.denied_requests:
        decisions.append(
            PolicyDecision(
                action=None,
                included=False,
                status="denied",
                reason=(
                    "Denied request reported separately; never converted into an automatic "
                    "permission grant."
                ),
                observed_operation=denied.observed_operation,
                event_source=denied.event_source,
                event_id=denied.event_id,
                event_time=denied.event_time,
                principal=denied.principal,
                resources=denied.resources,
            )
        )
    for failed in report.failed_requests:
        decisions.append(
            PolicyDecision(
                action=None,
                included=False,
                status="error",
                reason="Failed request excluded from automatic grants.",
                observed_operation=failed.observed_operation,
                event_source=failed.event_source,
                event_id=failed.event_id,
                event_time=failed.event_time,
                principal=failed.principal,
                resources=failed.resources,
            )
        )
    for unmapped in report.unmapped_operations:
        decisions.append(
            PolicyDecision(
                action=None,
                included=False,
                status="unmapped",
                reason=(
                    "Unsupported operation has no verified mapping; excluded from automatic "
                    "grants without a speculative permission."
                ),
                observed_operation=unmapped.observed_operation,
                event_source=unmapped.event_source,
                event_id=unmapped.event_id,
                event_time=unmapped.event_time,
                principal=unmapped.principal,
                resources=unmapped.resources,
                warnings=unmapped.warnings,
            )
        )
    for unresolved in report.unresolved_operations:
        decisions.append(
            PolicyDecision(
                action=None,
                included=False,
                status="insufficient_evidence",
                reason=(
                    "No unconditional verified IAM action could be determined; excluded from "
                    "automatic grants."
                ),
                observed_operation=unresolved.observed_operation,
                event_source=unresolved.event_source,
                event_id=unresolved.event_id,
                event_time=unresolved.event_time,
                principal=unresolved.principal,
                resources=unresolved.resources,
                mapping_source=unresolved.mapping_source,
                warnings=unresolved.warnings,
            )
        )

    used_sids: set[str] = set()
    statements: list[dict[str, Any]] = []
    for action in sorted(action_resources):
        resources = action_resources[action]
        if "*" in resources:
            # Wildcard is only permitted alone for verified account-level actions.
            final_resources = ["*"]
        else:
            final_resources = sorted(resources)
        statements.append(
            {
                "Sid": _make_sid(action, used_sids),
                "Effect": "Allow",
                "Action": [action],
                "Resource": final_resources,
            }
        )

    warnings = list(report.warnings)
    if not statements:
        warnings.append(
            "No eligible observed permissions passed policy checks; no deployable policy was "
            "generated."
        )
    for action in sorted(wildcard_actions):
        warnings.append(
            f"Action {action} requires Resource '*' because it has no resource-level IAM support."
        )

    return PolicyDraft(
        principal_arn=principal,
        statements=tuple(statements),
        decisions=tuple(decisions),
        warnings=tuple(dict.fromkeys(warnings)),
    )


def check_policy_coverage(draft: PolicyDraft) -> PolicyCoverageCheck:
    """Check that included evidence and generated statements back each other exactly."""
    statement_map: dict[str, set[str]] = {}
    for statement in draft.statements:
        actions = statement.get("Action", [])
        resources = set(statement.get("Resource", []))
        if isinstance(actions, str):
            actions = [actions]
        for action in actions:
            statement_map.setdefault(str(action), set()).update(str(r) for r in resources)

    decision_map: dict[str, set[str]] = {}
    for decision in draft.included_decisions:
        if decision.action:
            decision_map.setdefault(decision.action, set()).update(decision.resources)

    missing: list[str] = []
    for action, expected_resources in sorted(decision_map.items()):
        granted_resources = statement_map.get(action, set())
        if "*" in granted_resources:
            continue
        for resource in sorted(expected_resources):
            if resource not in granted_resources:
                missing.append(f"{action} on {resource}")

    overbroad: list[str] = []
    for action, granted_resources in sorted(statement_map.items()):
        observed_resources = decision_map.get(action, set())
        for resource in sorted(granted_resources):
            if "*" in observed_resources:
                continue
            if resource not in observed_resources:
                overbroad.append(f"{action} on {resource}")

    return PolicyCoverageCheck(
        ok=not missing and not overbroad,
        missing_coverage=tuple(missing),
        overbroad_grants=tuple(overbroad),
    )


def simulation_requests(draft: PolicyDraft) -> tuple[SimulationRequest, ...]:
    """Build positive and negative policy simulation probes from a policy draft."""
    positive_pairs: set[tuple[str, str]] = set()
    action_set: set[str] = set()
    for decision in draft.included_decisions:
        if not decision.action:
            continue
        action_set.add(decision.action)
        for resource in decision.resources:
            positive_pairs.add((decision.action, resource))

    requests = [
        SimulationRequest(action=action, resource=resource, expected="allowed")
        for action, resource in sorted(positive_pairs)
    ]

    observed_resources = sorted({r for _, r in positive_pairs if r != "*"})
    probe_resource = observed_resources[0] if observed_resources else "*"
    candidates = [
        "iam:CreateUser",
        "iam:DeleteUser",
        "ec2:RunInstances",
        "s3:DeleteBucket",
        "sqs:DeleteQueue",
        "dynamodb:DeleteTable",
        "s3:DeleteObject",
    ]
    negatives_added = 0
    for candidate in candidates:
        if candidate in action_set:
            continue
        requests.append(
            SimulationRequest(
                action=candidate, resource=probe_resource, expected="denied"
            )
        )
        negatives_added += 1
        if negatives_added == 2:
            break
    return tuple(requests)


def policy_to_dict(draft: PolicyDraft) -> dict[str, Any] | None:
    """Return an IAM policy document, or None when no deployable policy exists."""
    if not draft.has_deployable_policy:
        return None
    return {
        "Version": "2012-10-17",
        "Statement": [dict(statement) for statement in draft.statements],
    }


def write_policy_json(draft: PolicyDraft, path: str | Path) -> Path | None:
    """Write policy.json only when a deployable policy exists."""
    document = policy_to_dict(draft)
    if document is None:
        return None
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return output_path
