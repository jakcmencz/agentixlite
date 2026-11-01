from agentix.events import Event
from agentix.patterns import PatternEngine


def test_repeated_same_path_does_not_trigger_scan():
    p = PatternEngine(scan_limit=3, scan_window=5, subnet_limit=10, max_keys=100)
    out = []
    for i in range(5):
        out += p.classify(Event(1000 + i * 0.5, 'honey_api', '8.8.8.8', path='/same'))
    assert not any(x.name == 'scan_burst' for x in out)


def test_distinct_paths_trigger_scan():
    p = PatternEngine(scan_limit=3, scan_window=5, subnet_limit=100, max_keys=100)
    out = []
    for i in range(3):
        out += p.classify(Event(1000 + i, 'honey_api', '8.8.8.8', path=f'/x{i}'))
    assert any(x.name == 'scan_burst' for x in out)


def test_distributed_burst_triggers():
    p = PatternEngine(scan_limit=100, scan_window=5, subnet_limit=10, max_keys=100)
    out = []
    for i in range(10):
        out += p.classify(Event(1000 + i, 'honey_api', f'8.8.8.{i+1}', path='/health'))
    assert any(x.name == 'distributed_burst' for x in out)


def test_hint_sqli():
    p = PatternEngine()
    out = p.classify(Event(1000, 'honey_api', '8.8.8.8', path='/search', hinted_pattern='sqli_probe'))
    assert any(x.name == 'sqli_probe' for x in out)


def test_state_is_bounded():
    p = PatternEngine(max_keys=100)
    for i in range(1000):
        p.classify(Event(1000 + i, 'honey_api', f'8.8.{i // 256}.{i % 256}', path=f'/{i}'))
    assert len(p.ip_paths.data) <= 100
    assert len(p.rate_state) <= 100


def test_subnet_key_matches_ipv4_and_ipv6_network_semantics():
    assert PatternEngine.subnet_key("203.0.113.99") == "203.0.113.0/24"
    assert PatternEngine.subnet_key("2001:db8:1234:5678:abcd::1") == "2001:db8:1234:5678::/64"
    assert PatternEngine.subnet_key("2001:db8:1234:5679:abcd::1") != PatternEngine.subnet_key("2001:db8:1234:5678:abcd::1")
