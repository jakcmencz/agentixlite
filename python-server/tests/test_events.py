import pytest
from agentix.events import Event, MAX_EVENT_BYTES, classify_honey_lane, make_honey_event_from_metadata


def test_roundtrip():
    e = Event(1234.0, 'honey_api', '8.8.8.8', method='GET', path='/x', status=403)
    assert Event.from_json(e.to_json()).ip == '8.8.8.8'


def test_rejects_unknown_source():
    with pytest.raises(ValueError):
        Event(1.0, 'evil', '8.8.8.8').validate()


def test_rejects_oversized_payload():
    with pytest.raises(ValueError):
        Event.from_json(b'{"source":"honey_api","ip":"8.8.8.8","pad":"' + b'x' * MAX_EVENT_BYTES + b'"}')


def test_lane_is_not_client_priority():
    assert classify_honey_lane('sqli_probe', '/search') == 'honey_critical'
    assert classify_honey_lane('', '/health') == 'normal'


def test_query_not_persisted_but_can_influence_hint():
    e = make_honey_event_from_metadata(ip='8.8.8.8', method='GET', path='/search?x=union%20select', status=200, bytes_in=0, body_sha256='', user_agent='ua', hinted_pattern='sqli_probe')
    assert e.path == '/search'
    assert 'union' not in e.to_json()
