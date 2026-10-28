import errno
import socket
from agentix.client import NonBlockingUnixDatagramClient
from agentix.events import Event


def test_nonblocking_client_drops_without_retry(monkeypatch, tmp_path):
    path = str(tmp_path / 'missing.sock')
    calls = {'n': 0}

    class FakeSock:
        def sendto(self, *args, **kwargs):
            calls['n'] += 1
            raise BlockingIOError(errno.EAGAIN, 'would block')
        def close(self):
            pass

    class FakeSocketFactory:
        def __call__(self, *args, **kwargs):
            return FakeSock()

    monkeypatch.setattr('agentix.client.socket.socket', FakeSocketFactory())
    client = NonBlockingUnixDatagramClient({'normal': path})
    try:
        ok = client.send(Event(1000, 'honey_api', '8.8.8.8'), 'normal')
        assert ok is False
        assert calls['n'] == 1
        assert client.dropped['would_block'] == 1
    finally:
        client.close()


def test_client_never_creates_local_backlog(tmp_path):
    path = str(tmp_path / 'n.sock')
    receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    receiver.bind(path)
    client = NonBlockingUnixDatagramClient({'normal': path})
    try:
        for _ in range(100):
            client.send(Event(1000, 'honey_api', '8.8.8.8'), 'normal')
        assert not hasattr(client, '_queue')
    finally:
        client.close()
        receiver.close()
