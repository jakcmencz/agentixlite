import time
from agentix.buffer import RollingBuffer
from agentix.events import Event


def test_buffer_has_event_limit():
    b = RollingBuffer(2, 600)
    for i in range(3):
        b.push(Event(time.time(), "honey_api", "8.8.8.8", path=f"/x{i}"))
    assert len(b.snapshot()) == 2
    assert b.dropped == 1


def test_buffer_expires_old_events():
    b = RollingBuffer(10, 10)
    b.push(Event(100.0, "honey_api", "8.8.8.8", path="/x"))
    assert b.snapshot(111.0) == []
