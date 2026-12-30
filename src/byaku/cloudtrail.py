"""CloudTrail JSON ingestion and normalization.

Reads local exported CloudTrail JSON into normalized, immutable event records.
No network access or AWS credentials are used.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class CloudTrailError(ValueError):
    """Base error for unreadable or malformed CloudTrail input."""


class InvalidLogFormatError(CloudTrailError):
    """The file is not valid CloudTrail JSON or has an unsupported shape."""


class InvalidEventError(CloudTrailError):
    """A CloudTrail record is missing or has invalid required fields."""


@dataclass(frozen=True)
class Resource:
    """A resource referenced by a CloudTrail event."""

    arn: str | None
    account_id: str | None = None
    resource_type: str | None = None


@dataclass(frozen=True)
class Identity:
    """Normalized CloudTrail userIdentity."""

    identity_type: str | None = None
    principal_id: str | None = None
    arn: str | None = None
    account_id: str | None = None
    user_name: str | None = None
    invoked_by: str | None = None
    session_issuer_arn: str | None = None
    session_issuer_account_id: str | None = None
    session_issuer_user_name: str | None = None
    session_issuer_type: str | None = None
    mfa_authenticated: bool | None = None
    session_creation_date: datetime | None = None

    @property
    def is_assumed_role(self) -> bool:
        return self.identity_type == "AssumedRole" or self.session_issuer_arn is not None

    @property
    def canonical_principal_arn(self) -> str | None:
        """Return the IAM principal ARN when attribution is unambiguous.

        For assumed-role sessions, CloudTrail's ``arn`` is an STS session ARN
        (``arn:aws:sts::acct:assumed-role/Role/session``). The issuer ARN from
        ``sessionIssuer`` identifies the underlying IAM role instead.
        """
        if self.session_issuer_arn:
            return self.session_issuer_arn
        return self.arn


@dataclass(frozen=True)
class CloudTrailEvent:
    """Normalized CloudTrail event used by the rest of the pipeline."""

    event_time: datetime
    event_name: str
    event_source: str
    event_id: str | None = None
    aws_region: str | None = None
    recipient_account_id: str | None = None
    event_type: str | None = None
    event_category: str | None = None
    management_event: bool | None = None
    read_only: bool | None = None
    error_code: str | None = None
    error_message: str | None = None
    source_ip_address: str | None = None
    user_agent: str | None = None
    identity: Identity = field(default_factory=Identity)
    resources: tuple[Resource, ...] = ()
    request_parameters: dict[str, Any] | None = None
    response_elements: dict[str, Any] | None = None

    @property
    def is_error(self) -> bool:
        return bool(self.error_code)

    @property
    def is_denied(self) -> bool:
        return (self.error_code or "").lower() in {
            "accessdenied",
            "accessdeniedexception",
            "unauthorizedoperation",
            "client.unauthorizedoperation",
        }



def _parse_datetime(value: Any, *, index: int, field_name: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise InvalidEventError(f"Record {index}: {field_name} must be a non-empty string")
    text = value.strip()
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise InvalidEventError(
            f"Record {index}: {field_name} is not a valid ISO-8601 timestamp: {value!r}"
        ) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _optional_str(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _optional_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    return None


def _optional_dict(value: Any) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return value
    return None


def _required_str(raw: dict[str, Any], key: str, *, index: int) -> str:
    value = _optional_str(raw.get(key))
    if value is None:
        raise InvalidEventError(f"Record {index}: missing required field {key!r}")
    return value


def _normalize_identity(raw_identity: Any, *, index: int) -> Identity:
    if raw_identity is None:
        return Identity()
    if not isinstance(raw_identity, dict):
        raise InvalidEventError(f"Record {index}: userIdentity must be an object")

    session_context = _optional_dict(raw_identity.get("sessionContext")) or {}
    attributes = _optional_dict(session_context.get("attributes")) or {}
    issuer = _optional_dict(session_context.get("sessionIssuer")) or {}

    creation_date = None
    if attributes.get("creationDate") is not None:
        creation_date = _parse_datetime(
            attributes["creationDate"], index=index, field_name="sessionContext.attributes.creationDate"
        )

    mfa = attributes.get("mfaAuthenticated")
    mfa_authenticated: bool | None = None
    if isinstance(mfa, bool):
        mfa_authenticated = mfa
    elif isinstance(mfa, str):
        lowered = mfa.strip().lower()
        if lowered == "true":
            mfa_authenticated = True
        elif lowered == "false":
            mfa_authenticated = False

    return Identity(
        identity_type=_optional_str(raw_identity.get("type")),
        principal_id=_optional_str(raw_identity.get("principalId")),
        arn=_optional_str(raw_identity.get("arn")),
        account_id=_optional_str(raw_identity.get("accountId")),
        user_name=_optional_str(raw_identity.get("userName")),
        invoked_by=_optional_str(raw_identity.get("invokedBy")),
        session_issuer_arn=_optional_str(issuer.get("arn")),
        session_issuer_account_id=_optional_str(issuer.get("accountId")),
        session_issuer_user_name=_optional_str(issuer.get("userName")),
        session_issuer_type=_optional_str(issuer.get("type")),
        mfa_authenticated=mfa_authenticated,
        session_creation_date=creation_date,
    )


def _normalize_resources(raw_resources: Any, *, index: int) -> tuple[Resource, ...]:
    if raw_resources is None:
        return ()
    if not isinstance(raw_resources, list):
        raise InvalidEventError(f"Record {index}: resources must be an array")

    normalized: list[Resource] = []
    for resource_index, item in enumerate(raw_resources):
        if not isinstance(item, dict):
            raise InvalidEventError(
                f"Record {index}: resources[{resource_index}] must be an object"
            )
        normalized.append(
            Resource(
                arn=_optional_str(item.get("ARN") or item.get("arn")),
                account_id=_optional_str(item.get("accountId")),
                resource_type=_optional_str(item.get("type")),
            )
        )
    return tuple(normalized)


def normalize_event(raw: Any, *, index: int = 0) -> CloudTrailEvent:
    """Normalize one raw CloudTrail record.

    Raises ``InvalidEventError`` with the record index and field name when a
    required field is missing or malformed.
    """
    if not isinstance(raw, dict):
        raise InvalidEventError(f"Record {index}: event must be a JSON object")

    event_time = _parse_datetime(raw.get("eventTime"), index=index, field_name="eventTime")
    event_name = _required_str(raw, "eventName", index=index)
    event_source = _required_str(raw, "eventSource", index=index)

    return CloudTrailEvent(
        event_time=event_time,
        event_name=event_name,
        event_source=event_source,
        event_id=_optional_str(raw.get("eventID") or raw.get("eventId")),
        aws_region=_optional_str(raw.get("awsRegion")),
        recipient_account_id=_optional_str(raw.get("recipientAccountId")),
        event_type=_optional_str(raw.get("eventType")),
        event_category=_optional_str(raw.get("eventCategory")),
        management_event=_optional_bool(raw.get("managementEvent")),
        read_only=_optional_bool(raw.get("readOnly")),
        error_code=_optional_str(raw.get("errorCode")),
        error_message=_optional_str(raw.get("errorMessage")),
        source_ip_address=_optional_str(raw.get("sourceIPAddress")),
        user_agent=_optional_str(raw.get("userAgent")),
        identity=_normalize_identity(raw.get("userIdentity"), index=index),
        resources=_normalize_resources(raw.get("resources"), index=index),
        request_parameters=_optional_dict(raw.get("requestParameters")),
        response_elements=_optional_dict(raw.get("responseElements")),
    )


def _extract_records(data: Any) -> list[Any]:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        if "Records" in data:
            records = data["Records"]
            if not isinstance(records, list):
                raise InvalidLogFormatError("'Records' must be a JSON array")
            return records
        # Accept a single event object for convenience (e.g. a hand-made fixture).
        if "eventName" in data and "eventSource" in data:
            return [data]
    raise InvalidLogFormatError(
        "Expected a JSON array, a {'Records': [...]} envelope, or a single CloudTrail event"
    )


def parse_cloudtrail_data(data: Any) -> list[CloudTrailEvent]:
    """Parse already-decoded JSON data into normalized events."""
    records = _extract_records(data)
    return [normalize_event(record, index=index) for index, record in enumerate(records)]


def load_events(path: str | Path) -> list[CloudTrailEvent]:
    """Load and normalize CloudTrail events from a local JSON file."""
    log_path = Path(path)
    try:
        text = log_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise InvalidLogFormatError(f"Could not read {log_path}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InvalidLogFormatError(
            f"{log_path} is not valid JSON: {exc.msg} (line {exc.lineno}, column {exc.colno})"
        ) from exc
    return parse_cloudtrail_data(data)
