"""CloudTrail JSON ingestion and normalization.

Reads local exported CloudTrail JSON into normalized, immutable event records.
Supported inputs:

- ``{"Records": [...]}`` envelopes (common S3 export shape)
- Bare arrays of events
- Event History API envelopes: ``{"Events": [{"CloudTrailEvent": "..."}]}``
- Single event objects
- JSON Lines / newline-delimited event files
- Gzip-compressed files (``.gz``), detected by suffix or magic bytes
- Directories of export files (loaded recursively in sorted path order)

No network access, AWS CLI calls, or AWS credentials are used.
"""

from __future__ import annotations

import gzip
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_STS_ASSUMED_ROLE_RE = re.compile(
    r"^arn:(?P<partition>[^:]+):sts::(?P<account>[^:]+):assumed-role/(?P<role>[^/]+)/(?P<session>.+)$"
)
_LOG_SUFFIXES = {".json", ".jsonl", ".ndjson", ".gz"}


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
    attribution_status: str = "missing"
    attribution_note: str | None = None

    @property
    def is_assumed_role(self) -> bool:
        return self.identity_type == "AssumedRole" or self.session_issuer_arn is not None

    @property
    def canonical_principal_arn(self) -> str | None:
        """Return the IAM principal ARN only when attribution is unambiguous.

        For assumed-role sessions, CloudTrail's ``arn`` is an STS session ARN
        (``arn:aws:sts::acct:assumed-role/Role/session``). The issuer ARN from
        ``sessionIssuer`` identifies the underlying IAM role instead. Events
        whose assumed-role session is missing a usable issuer, or whose issuer
        conflicts with the session ARN, return ``None`` instead of guessing.
        """
        if self.attribution_status != "resolved":
            return None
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


def _role_arn_from_sts_session(session_arn: str) -> str | None:
    match = _STS_ASSUMED_ROLE_RE.match(session_arn)
    if not match:
        return None
    return (
        f"arn:{match.group('partition')}:iam::{match.group('account')}:role/"
        f"{match.group('role')}"
    )


def _resolve_attribution(
    *,
    identity_type: str | None,
    arn: str | None,
    session_issuer_arn: str | None,
) -> tuple[str, str | None]:
    """Classify whether a CloudTrail identity maps clearly to one IAM principal."""
    if session_issuer_arn:
        if arn and _STS_ASSUMED_ROLE_RE.match(arn):
            derived = _role_arn_from_sts_session(arn)
            if derived != session_issuer_arn:
                return (
                    "ambiguous",
                    f"sessionIssuer.arn {session_issuer_arn!r} does not match session ARN {arn!r}",
                )
        elif arn and ":iam::" in arn and ":role/" in arn and arn != session_issuer_arn:
            return (
                "ambiguous",
                f"sessionIssuer.arn {session_issuer_arn!r} does not match arn {arn!r}",
            )
        return "resolved", None

    if not arn:
        return "missing", "userIdentity has no ARN or sessionIssuer"

    if _STS_ASSUMED_ROLE_RE.match(arn) or identity_type == "AssumedRole":
        return "unresolved", "assumed-role session is missing sessionIssuer.arn"

    if ":iam::" in arn:
        return "resolved", None

    return "unresolved", f"ARN {arn!r} is not a direct IAM principal ARN"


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
            attributes["creationDate"],
            index=index,
            field_name="sessionContext.attributes.creationDate",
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

    identity_type = _optional_str(raw_identity.get("type"))
    arn = _optional_str(raw_identity.get("arn"))
    session_issuer_arn = _optional_str(issuer.get("arn"))
    attribution_status, attribution_note = _resolve_attribution(
        identity_type=identity_type,
        arn=arn,
        session_issuer_arn=session_issuer_arn,
    )

    return Identity(
        identity_type=identity_type,
        principal_id=_optional_str(raw_identity.get("principalId")),
        arn=arn,
        account_id=_optional_str(raw_identity.get("accountId")),
        user_name=_optional_str(raw_identity.get("userName")),
        invoked_by=_optional_str(raw_identity.get("invokedBy")),
        session_issuer_arn=session_issuer_arn,
        session_issuer_account_id=_optional_str(issuer.get("accountId")),
        session_issuer_user_name=_optional_str(issuer.get("userName")),
        session_issuer_type=_optional_str(issuer.get("type")),
        mfa_authenticated=mfa_authenticated,
        session_creation_date=creation_date,
        attribution_status=attribution_status,
        attribution_note=attribution_note,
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
                arn=_optional_str(item.get("ARN") or item.get("arn") or item.get("Arn")),
                account_id=_optional_str(item.get("accountId") or item.get("AccountId")),
                resource_type=_optional_str(item.get("type") or item.get("Type")),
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


def _unwrap_event_history_item(item: Any, *, index: int) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise InvalidLogFormatError(f"Events[{index}] must be a JSON object")

    payload = item.get("CloudTrailEvent")
    if isinstance(payload, str):
        try:
            decoded = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise InvalidLogFormatError(
                f"Events[{index}].CloudTrailEvent is not valid JSON: {exc.msg}"
            ) from exc
        if not isinstance(decoded, dict):
            raise InvalidLogFormatError(f"Events[{index}].CloudTrailEvent must decode to an object")
        event = dict(decoded)
    elif isinstance(payload, dict):
        event = dict(payload)
    elif payload is None:
        event = dict(item)
    else:
        raise InvalidLogFormatError(
            f"Events[{index}].CloudTrailEvent must be a JSON string or object"
        )

    if payload is not None:
        fallbacks = {
            "eventID": ("EventId", "eventID"),
            "eventTime": ("EventTime", "eventTime"),
            "eventName": ("EventName", "eventName"),
            "eventSource": ("EventSource", "eventSource"),
        }
        for target, sources in fallbacks.items():
            if not event.get(target):
                for source in sources:
                    if item.get(source) is not None:
                        event[target] = item[source]
                        break
        if not event.get("resources") and isinstance(item.get("Resources"), list):
            event["resources"] = [
                {
                    "ARN": resource.get("ARN") or resource.get("Arn") or resource.get("arn"),
                    "accountId": resource.get("accountId") or resource.get("AccountId"),
                    "type": resource.get("type") or resource.get("Type"),
                }
                if isinstance(resource, dict)
                else resource
                for resource in item["Resources"]
            ]
    else:
        # Event History summary without an embedded event object.
        if "eventName" not in event:
            aliases = {
                "eventName": "EventName",
                "eventSource": "EventSource",
                "eventTime": "EventTime",
                "eventID": "EventId",
                "awsRegion": "AwsRegion",
            }
            for target, source in aliases.items():
                if event.get(target) is None and item.get(source) is not None:
                    event[target] = item[source]
    return event


def _extract_records(data: Any) -> list[Any]:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        if "Records" in data:
            records = data["Records"]
            if not isinstance(records, list):
                raise InvalidLogFormatError("'Records' must be a JSON array")
            return records
        if "Events" in data:
            events = data["Events"]
            if not isinstance(events, list):
                raise InvalidLogFormatError("'Events' must be a JSON array")
            return [
                _unwrap_event_history_item(item, index=index)
                for index, item in enumerate(events)
            ]
        # Accept a single event object for convenience (e.g. a hand-made fixture).
        if "eventName" in data and "eventSource" in data:
            return [data]
    raise InvalidLogFormatError(
        "Expected a JSON array, a {'Records': [...]} envelope, an {'Events': [...]} "
        "envelope, or a single CloudTrail event"
    )


def parse_cloudtrail_data(data: Any) -> list[CloudTrailEvent]:
    """Parse already-decoded JSON data into normalized events."""
    records = _extract_records(data)
    return [normalize_event(record, index=index) for index, record in enumerate(records)]


def _parse_jsonl(text: str, *, source: str) -> list[CloudTrailEvent]:
    events: list[CloudTrailEvent] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            item = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise InvalidLogFormatError(
                f"{source}: invalid JSON on line {line_number}: {exc.msg}"
            ) from exc
        try:
            events.extend(parse_cloudtrail_data(item))
        except CloudTrailError as exc:
            raise type(exc)(f"{source} line {line_number}: {exc}") from exc
    return events


def _decode_log_bytes(raw: bytes, *, path: Path) -> str:
    if path.suffix.lower() == ".gz" or raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(raw)
        except OSError as exc:
            raise InvalidLogFormatError(f"Could not decompress {path}: {exc}") from exc
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InvalidLogFormatError(f"{path} is not valid UTF-8: {exc}") from exc


def _load_file(path: Path) -> list[CloudTrailEvent]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise InvalidLogFormatError(f"Could not read {path}: {exc}") from exc

    text = _decode_log_bytes(raw, path=path)
    if not text.strip():
        return []

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        non_empty_lines = [line for line in text.splitlines() if line.strip()]
        if len(non_empty_lines) > 1:
            return _parse_jsonl(text, source=str(path))
        raise InvalidLogFormatError(
            f"{path} is not valid JSON: {exc.msg} (line {exc.lineno}, column {exc.colno})"
        ) from exc

    try:
        return parse_cloudtrail_data(data)
    except CloudTrailError as exc:
        raise type(exc)(f"{path}: {exc}") from exc


def _discover_log_files(directory: Path) -> list[Path]:
    files = sorted(
        path
        for path in directory.rglob("*")
        if path.is_file()
        and not any(part.startswith(".") for part in path.relative_to(directory).parts)
        and path.suffix.lower() in _LOG_SUFFIXES
    )
    if not files:
        raise InvalidLogFormatError(f"No CloudTrail log files found in {directory}")
    return files


def load_events(path: str | Path) -> list[CloudTrailEvent]:
    """Load and normalize CloudTrail events from a local file or directory.

    Directories are searched recursively for JSON/JSONL/gzip export files in
    sorted path order. Gzip files may be named ``.json.gz`` or similar.
    """
    log_path = Path(path)
    if not log_path.exists():
        raise InvalidLogFormatError(f"Log path does not exist: {log_path}")

    if log_path.is_dir():
        events: list[CloudTrailEvent] = []
        for file_path in _discover_log_files(log_path):
            events.extend(_load_file(file_path))
        return events

    if not log_path.is_file():
        raise InvalidLogFormatError(f"Log path is not a file or directory: {log_path}")
    return _load_file(log_path)
