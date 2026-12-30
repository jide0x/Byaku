from datetime import UTC, datetime, timedelta

import pytest

from byaku.cloudtrail import normalize_event
from byaku.identity import IdentityFilterError, filter_events

ALICE = "arn:aws:iam::123456789012:user/alice"
BOB = "arn:aws:iam::123456789012:user/bob"
ROLE = "arn:aws:iam::123456789012:role/payment-service"


def make_event(
    *,
    identity: dict | None = None,
    event_time: str = "2026-12-01T12:00:00Z",
    event_id: str = "e1",
):
    raw = {
        "eventID": event_id,
        "eventTime": event_time,
        "eventName": "GetObject",
        "eventSource": "s3.amazonaws.com",
        "userIdentity": identity
        or {
            "type": "IAMUser",
            "arn": ALICE,
        },
    }
    return normalize_event(raw)


def test_filters_to_selected_principal_and_utc_window():
    reference = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)
    events = [
        make_event(event_id="inside", event_time="2026-12-20T12:00:00Z"),
        make_event(event_id="bob", identity={"type": "IAMUser", "arn": BOB}),
        make_event(event_id="old", event_time="2026-11-01T00:00:00Z"),
        make_event(event_id="future", event_time="2026-12-31T00:00:00Z"),
    ]

    result = filter_events(events, ALICE, 30, reference)

    assert [event.event_id for event in result.events] == ["inside"]
    assert result.total_events == 4
    assert result.excluded_other_principal == 1
    assert result.excluded_outside_window == 1
    assert result.excluded_future == 1
    assert result.window_start == reference - timedelta(days=30)
    assert any("other principals" in warning for warning in result.warnings)


def test_timezone_aware_boundaries_are_inclusive_in_utc():
    reference = datetime(2026, 12, 31, 0, 0, tzinfo=UTC)
    events = [
        make_event(event_id="start", event_time="2026-12-01T00:00:00Z"),
        make_event(event_id="end", event_time="2026-12-31T00:00:00Z"),
        make_event(event_id="before", event_time="2026-11-30T23:59:59Z"),
    ]

    result = filter_events(events, ALICE, 30, reference)

    assert [event.event_id for event in result.events] == ["start", "end"]


def test_ambiguous_and_unresolved_sessions_are_excluded_even_for_role():
    ambiguous = make_event(
        event_id="ambiguous",
        identity={
            "type": "AssumedRole",
            "arn": "arn:aws:sts::123456789012:assumed-role/payment-service/session",
            "sessionContext": {
                "sessionIssuer": {"arn": "arn:aws:iam::123456789012:role/other"}
            },
        },
    )
    unresolved = make_event(
        event_id="unresolved",
        identity={
            "type": "AssumedRole",
            "arn": "arn:aws:sts::123456789012:assumed-role/payment-service/session",
        },
    )
    resolved = make_event(
        event_id="resolved",
        identity={
            "type": "AssumedRole",
            "arn": "arn:aws:sts::123456789012:assumed-role/payment-service/session",
            "sessionContext": {
                "sessionIssuer": {"arn": ROLE},
            },
        },
    )

    result = filter_events(
        [ambiguous, unresolved, resolved],
        ROLE,
        30,
        datetime(2026, 12, 30, tzinfo=UTC),
    )

    assert [event.event_id for event in result.events] == ["resolved"]
    assert result.excluded_ambiguous == 2
    assert any("ambiguous" in warning for warning in result.warnings)


def test_reference_time_is_converted_to_utc():
    reference = datetime(2026, 12, 30, 14, 0, tzinfo=UTC).astimezone(
        datetime(2026, 12, 30, 14, 0, tzinfo=UTC).astimezone().tzinfo
    )
    result = filter_events([], ALICE, 1, reference)
    assert result.reference_time == datetime(2026, 12, 30, 14, 0, tzinfo=UTC)


def test_naive_reference_and_event_timestamps_rejected():
    with pytest.raises(IdentityFilterError):
        filter_events([], ALICE, 1, datetime(2026, 12, 30))

    event = make_event()
    broken = type(event)(
        **{**event.__dict__, "event_time": event.event_time.replace(tzinfo=None)}
    )
    with pytest.raises(IdentityFilterError):
        filter_events([broken], ALICE, 1, datetime(2026, 12, 30, tzinfo=UTC))


def test_invalid_principal_or_days_rejected():
    with pytest.raises(IdentityFilterError):
        filter_events([], "   ", 1, datetime(2026, 12, 30, tzinfo=UTC))
    with pytest.raises(IdentityFilterError):
        filter_events([], ALICE, 0, datetime(2026, 12, 30, tzinfo=UTC))
