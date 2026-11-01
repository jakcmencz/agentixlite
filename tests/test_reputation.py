from agentix.reputation import ReputationEngine


def rep():
    return ReputationEngine(40, 40, 80, 100, 10, 3600, ('127.0.0.1',), ('192.168.0.0/16',), True)


def test_private_is_not_blockable():
    assert rep().safe_to_block('192.168.1.10') is False


def test_public_is_blockable():
    assert rep().safe_to_block('8.8.8.8') is True


def test_honeypot_reaches_temp_ban():
    d = rep().decide(ip='8.8.8.8', score=100, last_seen=1000, pattern='honeypot_hit', now=1000)
    assert d.action == 'TEMP_BAN'


def test_pressure_does_not_lower_thresholds():
    d = rep().decide(ip='8.8.8.8', score=70, last_seen=1000, pattern='sqli_probe', now=1000)
    assert d.action == 'RATE_LIMIT'


def test_v071_half_life_decay_is_exact_at_half_life():
    r = ReputationEngine(40, 40, 80, 100, 10, 3600, ('127.0.0.1',), ('192.168.0.0/16',), True,
                          decay_mode='half_life', half_life_seconds=86400)
    assert r.apply_decay(80, 1000, 1000 + 86400) == 40.0


def test_v071_half_life_decay_is_monotonic_and_never_negative():
    r = ReputationEngine(40, 40, 80, 100, 10, 3600, (), (), True,
                          decay_mode='half_life', half_life_seconds=3600)
    values = [r.apply_decay(100, 1000, 1000 + t) for t in (0, 900, 3600, 7200, 1000000)]
    assert values == sorted(values, reverse=True)
    assert values[-1] >= 0
