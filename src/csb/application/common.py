"""Small shared helpers for use cases."""
from __future__ import annotations

import dataclasses
import uuid
from datetime import datetime
from typing import Any

from csb.events import Event


def new_request_id() -> str:
    return uuid.uuid4().hex


def _plain(v: Any) -> Any:
    if isinstance(v, datetime):
        return v.isoformat()
    if isinstance(v, (tuple, list)):
        return [_plain(x) for x in v]
    return v


def event_payload(ev: Event) -> dict[str, Any]:
    """Audit payload: dataclass fields, datetimes as isoformat, tuples as lists."""
    return {f.name: _plain(getattr(ev, f.name)) for f in dataclasses.fields(ev)}
