"""Optional AWS IAM Access Analyzer policy validation.

This module is only called when explicitly requested by the user. It uses
boto3's Access Analyzer ValidatePolicy API and never modifies AWS resources.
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


def _parse_finding(raw: Any) -> PolicyValidationFinding:
    if not isinstance(raw, dict):
        raw = {}
    locations_raw = raw.get("locations")
    locations = (
        tuple(locations_raw) if isinstance(locations_raw, list) else ()
    )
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


def validate_policy_document(
    policy_document: dict[str, Any],
    *,
    client: Any | None = None,
    region_name: str | None = None,
) -> PolicyValidationResult:
    """Validate one identity policy document with IAM Access Analyzer.

    Any SDK/credential/network error is returned as a ``failed`` result rather
    than raised, so the CLI can preserve artifacts and report that validation
    did not run.
    """
    try:
        policy_text = json.dumps(policy_document)
    except (TypeError, ValueError) as exc:
        return PolicyValidationResult(
            status="failed", error=f"Could not serialize policy document: {exc}"
        )

    try:
        if client is None:
            import boto3

            client = boto3.client("accessanalyzer", region_name=_resolve_region(region_name))
        raw_findings: list[Any] = []
        next_token: str | None = None
        while True:
            kwargs: dict[str, Any] = {
                "policyDocument": policy_text,
                "policyType": "IDENTITY_POLICY",
            }
            if next_token:
                kwargs["nextToken"] = next_token
            response = client.validate_policy(**kwargs)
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
