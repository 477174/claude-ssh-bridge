"""Every event in ALL_EVENTS has >=1 producer (publish(X(...))) and >=1 consumer (subscribe(X, ...))."""
from tests.architecture import _scan as s

EV = "from dataclasses import dataclass\nclass A: pass\nclass B: pass\nALL_EVENTS = (A, B)\n"


def test_all_events_parsed(src): assert len(s.declared_events(src)) == 34


def test_every_event_has_producer_and_consumer(src): assert s.event_violations(src) == []


def test_control_missing_producer_and_consumer_caught(seeded):
    root = seeded({"events.py": EV, "application/u.py": "async def f(bus):\n    await bus.publish(A(at=1))\n    bus.subscribe(A, h)\n"})
    v = s.event_violations(root)
    assert any(x.startswith("B: no producer") for x in v) and any(x.startswith("B: no consumer") for x in v)
    assert not any(x.startswith("A:") for x in v)


def test_control_complete_ok(seeded):
    root = seeded({"events.py": EV, "application/u.py": "async def f(bus):\n    await bus.publish(A())\n    await bus.publish(ev.B())\n    bus.subscribe(A, h)\n    bus.subscribe(ev.B, h)\n"})
    assert s.event_violations(root) == []
