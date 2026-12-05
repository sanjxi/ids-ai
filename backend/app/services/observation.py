from datetime import datetime, timedelta, timezone
from typing import Literal

ObservationSource = Literal["live", "pcap", "manual", "demo", "legacy"]


def utc_now():
    """UTC wall time for the existing timezone-naive SQL DateTime columns."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def utc_string(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def scoped(query, model, source=None, hours=None):
    if source:
        query = query.filter(model.source == source)
    if hours:
        cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=hours)
        query = query.filter(model.timestamp >= cutoff)
    return query
