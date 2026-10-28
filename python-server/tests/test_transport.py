import os
import socket
import time
from agentix.events import Event
from agentix.transport import EventReceiver


def _send(path, event):
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.sendto(event.to_json().encode(), path)


def _wait(fn, timeout=1.5):
    end = time.time() + timeout
    while time.time() < end:
        if fn(): return True
        time.sleep(0.01)
    return False


def test_normal_flood_is_bounded(tmp_path):
    n, h, c = [str(tmp_path / x) for x in ('n.sock', 'h.sock', 'c.sock')]
    r = EventReceiver(n, h, c, normal_queue_max=8, honey_critical_queue_max=4, host_critical_queue_max=4,
                      normal_per_ip_rate=1000, honey_critical_per_ip_rate=8, host_critical_per_ip_rate=8,
                      per_ip_queued_cap=4, state_max_ips=100)
    r.start()
    try:
        assert _wait(lambda: os.path.exists(n))
        for i in range(100): _send(n, Event(time.time(), 'honey_api', '8.8.8.8', path=f'/x{i}'))
        assert _wait(lambda: r.stats.received >= 1)
        assert r.normal.qsize() <= 8
        assert r.stats.queue_dropped > 0
        assert r.stats.per_ip_queue_dropped > 0
        assert r.stats.flood_markers == 0
    finally: r.stop()


def test_host_critical_survives_honey_flood(tmp_path):
    n, h, c = [str(tmp_path / x) for x in ('n.sock', 'h.sock', 'c.sock')]
    r = EventReceiver(n, h, c, normal_queue_max=8, honey_critical_queue_max=4, host_critical_queue_max=4,
                      normal_per_ip_rate=1000, honey_critical_per_ip_rate=1000, host_critical_per_ip_rate=8,
                      per_ip_queued_cap=4, state_max_ips=100)
    r.start()
    try:
        assert _wait(lambda: os.path.exists(h) and os.path.exists(c))
        for i in range(100): _send(h, Event(time.time(), 'honey_api', '8.8.8.8', path='/api/v2/admin/config'))
        _send(c, Event(time.time(), 'honeypot_port', '1.1.1.1', path='tcp/22222'))
        assert _wait(lambda: r.get_host_critical_nowait() is not None)
    finally: r.stop()


def test_lane_source_is_enforced(tmp_path):
    n, h, c = [str(tmp_path / x) for x in ('n.sock', 'h.sock', 'c.sock')]
    r = EventReceiver(n, h, c, normal_queue_max=8, honey_critical_queue_max=4, host_critical_queue_max=4, state_max_ips=100)
    r.start()
    try:
        assert _wait(lambda: os.path.exists(c))
        _send(c, Event(time.time(), 'honeypot_port', '8.8.8.8'))
        _send(c, Event(time.time(), 'honey_api', '8.8.8.8'))
        assert _wait(lambda: r.host_critical.qsize() >= 1)
        assert _wait(lambda: r.stats.invalid >= 1)
    finally: r.stop()


def test_per_ip_monopoly_is_limited(tmp_path):
    n, h, c = [str(tmp_path / x) for x in ('n.sock', 'h.sock', 'c.sock')]
    r = EventReceiver(n, h, c, normal_queue_max=32, honey_critical_queue_max=4, host_critical_queue_max=4,
                      normal_per_ip_rate=1000, honey_critical_per_ip_rate=8, host_critical_per_ip_rate=8,
                      per_ip_queued_cap=4, state_max_ips=100)
    r.start()
    try:
        assert _wait(lambda: os.path.exists(n))
        for i in range(100): _send(n, Event(time.time(), 'honey_api', '8.8.8.8', path=f'/x{i}'))
        _send(n, Event(time.time(), 'honey_api', '1.1.1.1', path='/legit'))
        assert _wait(lambda: r.stats.received >= 101)
        queued = []
        while True:
            ev = r.get_normal_nowait()
            if ev is None: break
            queued.append(ev.ip)
        assert '1.1.1.1' in queued
        assert queued.count('8.8.8.8') <= 4
    finally: r.stop()
