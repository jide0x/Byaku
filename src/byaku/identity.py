"""Principal attribution and UTC time-window filtering."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from byaku.cloudtrail import CloudTrailEvent


class IdentityFilterError(ValueError):
    """Raised when filtering inputs are invalid."""


@dataclass(frozen=True)
class FilterResult:
    """Events that matched a single canonical principal and UTC time window."""

    principal_arn: str
    reference_time: datetime
    window_start: datetime
    days: int
    events: tuple[CloudTrailEvent, ...]
    total_events: int
    excluded_other_principal: int
    excluded_ambiguous: int
    excluded_outside_window: int
    excluded_future: int
    warnings: tuple[str, ...]


def _as_utc(value: datetime, *, label: str) -> datetime:
    if not isinstance(value, datetime):
        raise IdentityFilterError(f"{label} must be a datetime")
    if value.tzinfo is None:
        raise IdentityFilterError(f"{label} must include timezone information (UTC)")
    return value.astimezone(UTC)


def filter_events(
    events: Iterable[CloudTrailEvent],
    principal: str,
    days: int,
    reference_time: datetime | None = None,
) -> FilterResult:
    """Keep only events for one unambiguously resolved principal in a UTC window.

    Ambiguous or unresolved sessions, events for other principals, and events
    outside ``[reference_time - days, reference_time]`` are excluded and
    counted. Naive or invalid event timestamps raise ``IdentityFilterError``
    instead of being allowed into the evidence/policy pipeline.
    """
    principal_arn = principal.strip()
    if not principal_arn:
        raise IdentityFilterError("Principal ARN cannot be empty")
    if days < 1:
        raise IdentityFilterError("days must be at least 1")

    reference = _as_utc(
        reference_time or datetime.now(UTC), label="reference_time"
    )
    window_start = reference - timedelta(days=days)

    selected: list[CloudTrailEvent] = []
    total = 0
    excluded_other = 0
    excluded_ambiguous = 0
    excluded_outside = 0
    excluded_future = 0

    for event in events:
        total += 1
        event_time = _as_utc(event.event_time, label="event_time")

        identity = event.identity
        canonical = identity.canonical_principal_arn
        if identity.attribution_status != "resolved" or canonical is None:
            excluded_ambiguous += 1
            continue
        if canonical != principal_arn:
            excluded_other += 1
            continue
        if event_time > reference:
            excluded_future += 1
            continue
        if event_time < window_start:
            excluded_outside += 1
            continue
        selected.append(event)

    warnings: list[str] = []
    if excluded_ambiguous:
        warnings.append(
            f"Excluded {excluded_ambiguous} event(s) with ambiguous or unresolved "
            "principal attribution."
        )
    if excluded_other:
        warnings.append(
            f"Excluded {excluded_other} event(s) for other principals."
        )
    if excluded_outside or excluded_future:
        warnings.append(
            f"Excluded {excluded_outside + excluded_future} event(s) outside the UTC analysis window."
        )
    if total == 0:
        warnings.append("No CloudTrail events were loaded.")
    if selected:
        if days < 7:
            warnings.append(
                f"Analysis window is short ({days} day(s)); infrequent operations may be missing."
            )
        if len(selected) < 5:
            warnings.append(
                f"Only {len(selected)} event(s) matched the selected principal and window; "
                "coverage may be too small to establish least privilege."
            )

    return FilterResult(
        principal_arn=principal_arn,
        reference_time=reference,
        window_start=window_start,
        days=days,
        events=tuple(selected),
        total_events=total,
        excluded_other_principal=excluded_other,
        excluded_ambiguous=excluded_ambiguous,
        excluded_outside_window=excluded_outside,
        excluded_future=excluded_future,
        warnings=tuple(warnings),
    )
