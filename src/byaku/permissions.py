"""Verified CloudTrail operation to IAM permission mapping layer."""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from byaku.cloudtrail import CloudTrailEvent

_DATA_PATH = Path(__file__).with_name("data") / "aws_mappings.json"
_REQUIREMENTS = {"required", "alternative", "conditional"}
_RESOLUTION_STATUSES = ("mapped", "unmapped", "denied", "error")


class MappingError(ValueError):
    """Raised when the versioned mapping data is invalid."""


@dataclass(frozen=True)
class ActionMapping:
    """One IAM action associated with a CloudTrail operation."""

    action: str
    requirement: str
    resource_types: tuple[str, ...] = ()
    access_level: str | None = None
    when: str | None = None
    when_parameter: str | None = None
    replaces: str | None = None
    resource_role: str | None = None

    @property
    def is_sensitive(self) -> bool:
        return "permissions management" in (self.access_level or "").lower()


@dataclass(frozen=True)
class OperationMapping:
    """Verified mapping for one (eventSource, eventName) pair."""

    event_source: str
    operation: str
    service_prefix: str
    actions: tuple[ActionMapping, ...]
    notes: tuple[str, ...]
    sources: tuple[str, ...]
    sensitive: bool = False

    @property
    def required_actions(self) -> tuple[str, ...]:
        return tuple(a.action for a in self.actions if a.requirement == "required")

    @property
    def alternative_actions(self) -> tuple[ActionMapping, ...]:
        return tuple(a for a in self.actions if a.requirement == "alternative")

    @property
    def conditional_actions(self) -> tuple[ActionMapping, ...]:
        return tuple(a for a in self.actions if a.requirement == "conditional")

    @property
    def all_actions(self) -> tuple[str, ...]:
        return tuple(a.action for a in self.actions)

    @property
    def is_sensitive(self) -> bool:
        return self.sensitive or any(
            action.is_sensitive
            for action in self.actions
            if action.requirement in {"required", "alternative"}
        )


@dataclass(frozen=True)
class MappingCatalog:
    """Loaded mapping data and source references."""

    schema_version: int
    verified_on: str
    sources: dict[str, str]
    mappings: dict[tuple[str, str], OperationMapping]
    services: dict[str, str]


@dataclass(frozen=True)
class PermissionResolution:
    """Result of resolving one normalized CloudTrail event to IAM actions."""

    status: Literal["mapped", "unmapped", "denied", "error"]
    event_source: str
    event_name: str
    mapping: OperationMapping | None
    recommended_actions: tuple[str, ...]
    warnings: tuple[str, ...]
    sensitive: bool = False

    @property
    def is_mapped(self) -> bool:
        return self.status == "mapped"


def _require_bool(value: Any, context: str) -> bool:
    if not isinstance(value, bool):
        raise MappingError(f"{context} must be a boolean")
    return value


def _require_str(value: Any, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise MappingError(f"{context} must be a non-empty string")
    return value.strip()


def _require_str_list(value: Any, context: str) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise MappingError(f"{context} must be a list of strings")
    return tuple(item.strip() for item in value if item.strip())


def _validate_action(
    raw: Any,
    *,
    context: str,
    operation_actions: set[str],
    service_prefix: str,
) -> ActionMapping:
    if not isinstance(raw, dict):
        raise MappingError(f"{context} must be an object")

    action = _require_str(raw.get("action"), f"{context}.action")
    if "*" in action or "?" in action:
        raise MappingError(f"{context}.action must not contain wildcards: {action!r}")
    if ":" not in action:
        raise MappingError(f"{context}.action must be in service:Action form: {action!r}")

    requirement = _require_str(raw.get("requirement"), f"{context}.requirement")
    if requirement not in _REQUIREMENTS:
        raise MappingError(
            f"{context}.requirement must be one of {sorted(_REQUIREMENTS)}, got {requirement!r}"
        )

    action_prefix = action.split(":", 1)[0]
    if requirement == "required" and action_prefix != service_prefix:
        raise MappingError(
            f"{context}: required action {action!r} does not match service prefix {service_prefix!r}"
        )

    resource_types = _require_str_list(
        raw.get("resource_types", []), f"{context}.resource_types"
    )
    access_level = raw.get("access_level")
    if access_level is not None:
        access_level = _require_str(access_level, f"{context}.access_level")

    when = raw.get("when")
    if when is not None:
        when = _require_str(when, f"{context}.when")

    when_parameter = raw.get("when_parameter")
    if when_parameter is not None:
        when_parameter = _require_str(when_parameter, f"{context}.when_parameter")

    replaces = raw.get("replaces")
    if requirement == "alternative":
        if not replaces:
            raise MappingError(f"{context}: alternative action must set 'replaces'")
        replaces = _require_str(replaces, f"{context}.replaces")
        if replaces not in operation_actions:
            raise MappingError(
                f"{context}: replaces references unknown action {replaces!r} in this operation"
            )

    resource_role = raw.get("resource_role")
    if resource_role is not None:
        resource_role = _require_str(resource_role, f"{context}.resource_role")

    return ActionMapping(
        action=action,
        requirement=requirement,
        resource_types=resource_types,
        access_level=access_level,
        when=when,
        when_parameter=when_parameter,
        replaces=replaces,
        resource_role=resource_role,
    )


def parse_catalog(data: Any) -> MappingCatalog:
    """Validate and parse mapping JSON data."""
    if not isinstance(data, dict):
        raise MappingError("Mapping data must be a JSON object")

    schema_version = data.get("schema_version")
    if schema_version != 1:
        raise MappingError(f"Unsupported schema_version: {schema_version!r}")

    verified_on = _require_str(data.get("verified_on"), "verified_on")

    raw_sources = data.get("sources")
    if not isinstance(raw_sources, dict) or not raw_sources:
        raise MappingError("sources must be a non-empty object")
    sources: dict[str, str] = {}
    for key, url in raw_sources.items():
        source_key = _require_str(key, "sources key")
        source_url = _require_str(url, f"sources.{source_key}")
        if not source_url.startswith("https://"):
            raise MappingError(f"sources.{source_key} must be an https URL")
        sources[source_key] = source_url

    raw_services = data.get("services")
    if not isinstance(raw_services, dict) or not raw_services:
        raise MappingError("services must be a non-empty object")

    mappings: dict[tuple[str, str], OperationMapping] = {}
    services: dict[str, str] = {}
    for event_source, raw_service in raw_services.items():
        event_source = _require_str(event_source, "service event source")
        if not isinstance(raw_service, dict):
            raise MappingError(f"services.{event_source} must be an object")
        service_prefix = _require_str(
            raw_service.get("service_prefix"), f"services.{event_source}.service_prefix"
        )
        services[event_source] = service_prefix
        service_sources = _require_str_list(
            raw_service.get("sources", []), f"services.{event_source}.sources"
        )
        for source_key in service_sources:
            if source_key not in sources:
                raise MappingError(
                    f"services.{event_source}.sources references unknown source {source_key!r}"
                )

        raw_operations = raw_service.get("operations")
        if not isinstance(raw_operations, dict) or not raw_operations:
            raise MappingError(f"services.{event_source}.operations must be a non-empty object")

        for operation, raw_mapping in raw_operations.items():
            operation = _require_str(operation, f"services.{event_source} operation")
            context = f"services.{event_source}.operations.{operation}"
            if not isinstance(raw_mapping, dict):
                raise MappingError(f"{context} must be an object")

            raw_actions = raw_mapping.get("actions")
            if not isinstance(raw_actions, list) or not raw_actions:
                raise MappingError(f"{context}.actions must be a non-empty list")

            # First collect action names so alternatives can validate 'replaces'.
            action_names: set[str] = set()
            for action_index, raw_action in enumerate(raw_actions):
                if not isinstance(raw_action, dict):
                    raise MappingError(f"{context}.actions[{action_index}] must be an object")
                name = _require_str(
                    raw_action.get("action"), f"{context}.actions[{action_index}].action"
                )
                if name in action_names:
                    raise MappingError(f"{context}: duplicate action {name!r}")
                action_names.add(name)

            actions = tuple(
                _validate_action(
                    raw_action,
                    context=f"{context}.actions[{action_index}]",
                    operation_actions=action_names,
                    service_prefix=service_prefix,
                )
                for action_index, raw_action in enumerate(raw_actions)
            )
            if not any(action.requirement == "required" for action in actions):
                # Conditional-only mappings are valid (for example TransactWriteItems),
                # but must explain why in notes so policy generation can flag them.
                notes_check = raw_mapping.get("notes")
                if not notes_check:
                    raise MappingError(
                        f"{context}: mapping with no required actions must include notes"
                    )

            notes_value = raw_mapping.get("notes", "")
            if isinstance(notes_value, list):
                notes = _require_str_list(notes_value, f"{context}.notes")
            elif isinstance(notes_value, str):
                notes = (notes_value,) if notes_value.strip() else ()
            else:
                raise MappingError(f"{context}.notes must be a string or list of strings")

            mapping_sources = _require_str_list(
                raw_mapping.get("sources", list(service_sources)), f"{context}.sources"
            )
            if not mapping_sources:
                raise MappingError(f"{context}.sources must not be empty")
            resolved_source_urls: list[str] = []
            for source_key in mapping_sources:
                if source_key not in sources:
                    raise MappingError(f"{context}.sources references unknown source {source_key!r}")
                resolved_source_urls.append(sources[source_key])

            sensitive = _require_bool(
                raw_mapping.get("sensitive", False), f"{context}.sensitive"
            )
            key = (event_source, operation)
            if key in mappings:
                raise MappingError(f"Duplicate mapping for {key!r}")
            mappings[key] = OperationMapping(
                event_source=event_source,
                operation=operation,
                service_prefix=service_prefix,
                actions=actions,
                notes=notes,
                sources=tuple(resolved_source_urls),
                sensitive=sensitive,
            )

    return MappingCatalog(
        schema_version=schema_version,
        verified_on=verified_on,
        sources=sources,
        mappings=mappings,
        services=services,
    )


@lru_cache(maxsize=1)
def load_catalog() -> MappingCatalog:
    """Load and validate the bundled mapping data once."""
    try:
        text = _DATA_PATH.read_text(encoding="utf-8")
    except OSError as exc:
        raise MappingError(f"Could not read mapping data at {_DATA_PATH}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise MappingError(f"Invalid mapping JSON in {_DATA_PATH}: {exc.msg}") from exc
    return parse_catalog(data)


def lookup_mapping(event_source: str, event_name: str) -> OperationMapping | None:
    """Return the verified mapping for an event source/name, if one exists."""
    return load_catalog().mappings.get((event_source, event_name))


def list_supported_operations(service: str | None = None) -> list[str]:
    """List mapped event names, optionally filtered by event source or service prefix."""
    catalog = load_catalog()
    result: list[str] = []
    for (event_source, operation), mapping in sorted(catalog.mappings.items()):
        if service is not None and service not in (event_source, mapping.service_prefix):
            continue
        result.append(operation)
    return result


def _request_has_value(request_parameters: dict[str, Any] | None, name: str) -> bool:
    if not request_parameters:
        return False
    lowered = name.lower()
    for key, value in request_parameters.items():
        if str(key).lower() != lowered:
            continue
        if value is None or value is False or value == "":
            continue
        if isinstance(value, (list, dict)) and not value:
            continue
        return True
    return False


def _has_meaningful_value(value: Any) -> bool:
    if value is None or value is False or value == "":
        return False
    return not (isinstance(value, (list, tuple, dict, set)) and not value)


def _value_text(value: Any) -> str:
    if isinstance(value, str):
        return value.lower()
    if isinstance(value, (list, tuple, set)):
        return " ".join(_value_text(item) for item in value)
    if isinstance(value, dict):
        return " ".join(f"{key}={_value_text(item)}" for key, item in value.items())
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).lower()


def _parameter_pairs(event: CloudTrailEvent) -> tuple[tuple[str, Any], ...]:
    pairs: list[tuple[str, Any]] = []
    for mapping in (event.request_parameters, event.response_elements):
        if not isinstance(mapping, dict):
            continue
        for key, value in mapping.items():
            if _has_meaningful_value(value):
                pairs.append((str(key).lower(), value))
    return tuple(pairs)


def _condition_triggered(action: ActionMapping, pairs: tuple[tuple[str, Any], ...]) -> bool:
    if action.when_parameter:
        lowered = action.when_parameter.lower()
        for key, value in pairs:
            if key == lowered and _has_meaningful_value(value):
                return True
        return False

    name = action.action.lower()

    def key_or_value_contains(*needles: str) -> bool:
        for key, value in pairs:
            text = _value_text(value)
            haystack = f"{key}={text}"
            if any(needle in haystack for needle in needles):
                return True
        return False

    if "kms:" in name or name.endswith(":decrypt") or "generatedatakey" in name:
        for key, value in pairs:
            text = _value_text(value)
            if "kms" in key or "kms" in text:
                return True
            if "server-side-encryption" in key and ("aws:kms" in text):
                return True
        return False

    if "acl" in name:
        return key_or_value_contains("acl", "accesscontrol")
    if "tag" in name:
        return key_or_value_contains("tag")
    if "bypassgovernanceretention" in name:
        return key_or_value_contains("bypass-governance", "bypassgovernance", "governance")
    if "legalhold" in name:
        return key_or_value_contains("legal-hold", "legalhold", "object-lock")
    if "retention" in name:
        return key_or_value_contains("retention", "object-lock")
    if "objectlockconfiguration" in name or "objectlock" in name:
        return key_or_value_contains("object-lock", "objectlock")
    if "versioning" in name:
        return key_or_value_contains("versioning")
    if "ownership" in name:
        return key_or_value_contains("ownership", "objectownership")
    if "replication" in name or "replicatesettings" in name or "readdataforreplication" in name:
        return key_or_value_contains("replica", "replication", "globaltable")

    return False


def triggered_conditional_actions(
    event: CloudTrailEvent, mapping: OperationMapping
) -> tuple[ActionMapping, ...]:
    """Return conditional mapping actions triggered by observed request/response data.

    These are mandatory dependencies that v0.1 does not automatically grant;
    their presence should exclude a recommendation from the deployable policy.
    """
    if not mapping.conditional_actions:
        return ()
    pairs = _parameter_pairs(event)
    if not pairs:
        return ()
    return tuple(
        action
        for action in mapping.conditional_actions
        if _condition_triggered(action, pairs)
    )


def condition_evidence_for(
    event: CloudTrailEvent, actions: tuple[ActionMapping, ...]
) -> tuple[str, ...]:
    """Return concise request/response evidence that triggered conditions."""
    if not actions:
        return ()
    tokens: set[str] = set()
    for action in actions:
        name = action.action.lower()
        if "kms" in name or "decrypt" in name or "generatedatakey" in name:
            tokens.update({"kms", "server-side-encryption", "sse"})
        for token in (
            "acl",
            "accesscontrol",
            "tag",
            "retention",
            "legal-hold",
            "legalhold",
            "object-lock",
            "objectlock",
            "versioning",
            "ownership",
            "replica",
            "replication",
            "globaltable",
            "governance",
        ):
            if token in name:
                tokens.add(token)
        if "bypassgovernanceretention" in name:
            tokens.update({"bypass-governance", "bypassgovernance", "governance"})
        if "replication" in name or "replicatesettings" in name:
            tokens.update({"replica", "replication", "globaltable"})

    evidence: list[str] = []
    for key, value in _parameter_pairs(event):
        haystack = f"{key}={_value_text(value)}"
        if any(token in haystack for token in tokens):
            value_text = str(value)
            if len(value_text) > 120:
                value_text = value_text[:117] + "..."
            evidence.append(f"{key}={value_text}")
    return tuple(dict.fromkeys(evidence))


def resolve_event(event: CloudTrailEvent) -> PermissionResolution:
    """Resolve one normalized CloudTrail event into conservative IAM actions.

    Denied and failed events never produce recommended permissions. Only
    ``required`` actions are recommended by default; conditional actions and
    unused alternatives are reported as warnings for review.
    """
    if event.is_denied:
        return PermissionResolution(
            status="denied",
            event_source=event.event_source,
            event_name=event.event_name,
            mapping=None,
            recommended_actions=(),
            warnings=("Denied call is an investigation clue, not an automatic grant.",),
        )
    if event.is_error:
        return PermissionResolution(
            status="error",
            event_source=event.event_source,
            event_name=event.event_name,
            mapping=None,
            recommended_actions=(),
            warnings=(f"Event failed with errorCode {event.error_code!r}; no permission recommended.",),
        )

    mapping = lookup_mapping(event.event_source, event.event_name)
    if mapping is None:
        return PermissionResolution(
            status="unmapped",
            event_source=event.event_source,
            event_name=event.event_name,
            mapping=None,
            recommended_actions=(),
            warnings=(
                (
                    f"No verified mapping for {event.event_source} / {event.event_name}; "
                    "unsupported operation left unmapped without a speculative permission."
                ),
            ),
        )

    recommended = list(mapping.required_actions)
    warnings: list[str] = []

    for alternative in mapping.alternative_actions:
        applies = alternative.when_parameter is not None and _request_has_value(
            event.request_parameters, alternative.when_parameter
        )
        if applies:
            if alternative.replaces in recommended:
                recommended[recommended.index(alternative.replaces)] = alternative.action
            elif alternative.action not in recommended:
                recommended.append(alternative.action)
        elif alternative.when:
            warnings.append(
                f"Alternative {alternative.action} applies when {alternative.when}; "
                f"used {alternative.replaces or 'required action'} instead."
            )

    for conditional in mapping.conditional_actions:
        detail = f" when {conditional.when}" if conditional.when else ""
        warnings.append(f"Conditionally required action {conditional.action}{detail}.")

    if not recommended:
        warnings.append(
            "No unconditional IAM action could be determined; inspect the event request parameters."
        )
    if mapping.is_sensitive:
        warnings.append("Sensitive or destructive operation; manual review required.")

    return PermissionResolution(
        status="mapped",
        event_source=event.event_source,
        event_name=event.event_name,
        mapping=mapping,
        recommended_actions=tuple(dict.fromkeys(recommended)),
        warnings=tuple(warnings),
        sensitive=mapping.is_sensitive,
    )
