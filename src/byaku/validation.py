"""Optional AWS IAM Access Analyzer and IAM policy simulation validation.

These functions are only called when explicitly requested by the user. They use
boto3 and never modify AWS resources.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any, Literal

ValidationStatus = Literal["passed", "findings", "not_run", "failed"]


@dataclass(frozen=True)
class PolicyValidationFinding:
    """One finding returned by IAM Access Analyzer ValidatePolicy."""

    finding_type: str
    issue_code: str
    message: str
    learn_more_link: str | None = None
    locations: tuple[Any, ...] = ()


@dataclass(frozen=True)
class PolicyValidationResult:
    """Outcome of optional AWS policy validation."""

    status: ValidationStatus
    findings: tuple[PolicyValidationFinding, ...] = ()
    error: str | None = None

    @property
    def passed(self) -> bool:
        return self.status == "passed"

    @property
    def has_errors(self) -> bool:
        return any(finding.finding_type.upper() == "ERROR" for finding in self.findings)


@dataclass(frozen=True)
class PolicySimulationCheck:
    """Result of one IAM policy simulation check."""

    action: str
    resource: str
    expected: str
    decision: str
    passed: bool
    matched_statement: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class PolicySimulationResult:
    """Outcome of optional AWS IAM policy simulation."""

    status: ValidationStatus
    checks: tuple[PolicySimulationCheck, ...] = ()
    error: str | None = None

    @property
    def failed_checks(self) -> tuple[PolicySimulationCheck, ...]:
        return tuple(check for check in self.checks if not check.passed)


def _parse_finding(raw: Any) -> PolicyValidationFinding:
    if not isinstance(raw, dict):
        raw = {}
    locations_raw = raw.get("locations")
    locations = tuple(locations_raw) if isinstance(locations_raw, list) else ()
    message = raw.get("findingDetails") or raw.get("message") or ""
    return PolicyValidationFinding(
        finding_type=str(raw.get("findingType") or "UNKNOWN"),
        issue_code=str(raw.get("issueCode") or ""),
        message=str(message),
        learn_more_link=str(raw["learnMoreLink"]) if raw.get("learnMoreLink") else None,
        locations=locations,
    )


def _resolve_region(region_name: str | None) -> str:
    return (
        region_name
        or os.environ.get("AWS_REGION")
        or os.environ.get("AWS_DEFAULT_REGION")
        or "us-east-1"
    )


def _make_client(
    service: str,
    *,
    client: Any | None,
    profile_name: str | None,
    region_name: str | None,
) -> Any:
    if client is not None:
        return client
    import boto3

    if profile_name:
        session = boto3.Session(
            profile_name=profile_name, region_name=_resolve_region(region_name)
        )
        return session.client(service)
    return boto3.client(service, region_name=_resolve_region(region_name))


def validate_policy_document(
    policy_document: dict[str, Any],
    *,
    client: Any | None = None,
    profile_name: str | None = None,
    region_name: str | None = None,
) -> PolicyValidationResult:
    """Validate one identity policy document with IAM Access Analyzer."""
    try:
        policy_text = json.dumps(policy_document)
    except (TypeError, ValueError) as exc:
        return PolicyValidationResult(
            status="failed", error=f"Could not serialize policy document: {exc}"
        )

    try:
        accessanalyzer = _make_client(
            "accessanalyzer",
            client=client,
            profile_name=profile_name,
            region_name=region_name,
        )
        raw_findings: list[Any] = []
        next_token: str | None = None
        while True:
            kwargs: dict[str, Any] = {
                "policyDocument": policy_text,
                "policyType": "IDENTITY_POLICY",
            }
            if next_token:
                kwargs["nextToken"] = next_token
            response = accessanalyzer.validate_policy(**kwargs)
            if not isinstance(response, dict):
                raise TypeError("ValidatePolicy response was not a dictionary")
            findings_page = response.get("findings", [])
            if isinstance(findings_page, list):
                raw_findings.extend(findings_page)
            next_token = response.get("nextToken")
            if not next_token:
                break
    except ImportError as exc:
        return PolicyValidationResult(
            status="failed", error=f"boto3 is not available: {exc}"
        )
    except Exception as exc:  # noqa: BLE001 - convert AWS/SDK errors into a result
        return PolicyValidationResult(
            status="failed", error=f"{type(exc).__name__}: {exc}"
        )

    findings = tuple(_parse_finding(item) for item in raw_findings)
    if findings:
        return PolicyValidationResult(status="findings", findings=findings)
    return PolicyValidationResult(status="passed")


def simulate_policy_document(
    policy_document: dict[str, Any],
    principal_arn: str,
    checks: Any,
    *,
    client: Any | None = None,
    profile_name: str | None = None,
    region_name: str | None = None,
) -> PolicySimulationResult:
    """Run positive/negative IAM SimulatePrincipalPolicy checks via boto3."""
    try:
        policy_text = json.dumps(policy_document)
    except (TypeError, ValueError) as exc:
        return PolicySimulationResult(
            status="failed", error=f"Could not serialize policy document: {exc}"
        )

    try:
        iam = _make_client(
            "iam",
            client=client,
            profile_name=profile_name,
            region_name=region_name,
        )
        results: list[PolicySimulationCheck] = []
        for request in checks:
            action = request.action
            resource = request.resource
            expected = request.expected
            try:
                response = iam.simulate_principal_policy(
                    PolicySourceArn=principal_arn,
                    PolicyInputList=[policy_text],
                    ActionNames=[action],
                    ResourceArns=[resource],
                )
                if not isinstance(response, dict):
                    raise TypeError("SimulatePrincipalPolicy response was not a dictionary")
                eval_results = response.get("EvaluationResults", [])
                first = eval_results[0] if isinstance(eval_results, list) and eval_results else {}
                decision = str(first.get("EvalDecision") or "unknown")
                matched = first.get("MatchedStatements")
                matched_statement = None
                if isinstance(matched, list) and matched:
                    sid = matched[0].get("Sid") if isinstance(matched[0], dict) else None
                    matched_statement = str(sid) if sid else None
                allowed = decision.lower() == "allowed"
                passed = allowed if expected == "allowed" else not allowed
                results.append(
                    PolicySimulationCheck(
                        action=action,
                        resource=resource,
                        expected=expected,
                        decision=decision,
                        passed=passed,
                        matched_statement=matched_statement,
                    )
                )
            except Exception as exc:  # noqa: BLE001 - report per-check failure
                results.append(
                    PolicySimulationCheck(
                        action=action,
                        resource=resource,
                        expected=expected,
                        decision="error",
                        passed=False,
                        error=f"{type(exc).__name__}: {exc}",
                    )
                )
    except ImportError as exc:
        return PolicySimulationResult(
            status="failed", error=f"boto3 is not available: {exc}"
        )
    except Exception as exc:  # noqa: BLE001
        return PolicySimulationResult(
            status="failed", error=f"{type(exc).__name__}: {exc}"
        )

    check_tuple = tuple(results)
    if any(check.error for check in check_tuple):
        return PolicySimulationResult(status="failed", checks=check_tuple)
    if any(not check.passed for check in check_tuple):
        return PolicySimulationResult(status="findings", checks=check_tuple)
    return PolicySimulationResult(status="passed", checks=check_tuple)
