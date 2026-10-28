from pathlib import Path

from agentix.mmap_ring import MMapSpscRing
from agentix.sketch import CountMinSketch


def test_count_min_sketch_is_fixed_size_and_conservative(tmp_path):
    cms = CountMinSketch(width=128, depth=4, secret=b'test')
    for i in range(10000):
        cms.add(f'key-{i}', 1)
    assert cms.memory_bytes == 128 * 4 * 8
    assert cms.total == 10000
    assert cms.estimate('key-1') >= 1
    assert cms.estimate('missing') >= 0
    assert cms.epsilon > 0 and 0 < cms.delta < 1


def test_mmap_spsc_ring_is_bounded_and_roundtrips(tmp_path):
    path = Path(tmp_path) / 'ring.bin'
    producer = MMapSpscRing(path, capacity=4, slot_bytes=64, create=True)
    consumer = MMapSpscRing(path, capacity=4, slot_bytes=64, create=False)
    try:
        assert producer.consume() is None
        for i in range(4):
            assert producer.produce(f'event-{i}'.encode())
        assert producer.produce(b'overflow') is False
        assert [consumer.consume() for _ in range(4)] == [b'event-0', b'event-1', b'event-2', b'event-3']
        assert consumer.consume() is None
        assert producer.produce(b'after-wrap')
        assert consumer.consume() == b'after-wrap'
    finally:
        consumer.close()
        producer.close()
