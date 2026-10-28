import pytest
import time
from agentix.engine import FirewallController, _FirewallRequest
from agentix.firewall import FirewallResult

class FakeFirewall:
    def __init__(self): self.batches=[]
    def block_many(self, ips, timeout_seconds): self.batches.append((list(ips),timeout_seconds)); return FirewallResult(len(ips),len(ips),0)


def test_batches():
    fw=FakeFirewall(); ctl=FirewallController(fw,max_queue=100,max_batch_ips=16,batch_interval=0.02,max_batches_per_minute=60,max_retry_seconds=5); ctl.start()
    try:
        for i in range(8): assert ctl.submit(_FirewallRequest(f'8.8.8.{i+1}',100,'test',60,time.time()))=='QUEUED'
        end=time.time()+1
        while time.time()<end and not fw.batches: time.sleep(0.01)
        assert len(fw.batches)==1 and len(fw.batches[0][0])==8
    finally: ctl.stop()


def test_budget_is_batch_based():
    fw=FakeFirewall(); ctl=FirewallController(fw,max_queue=100,max_batch_ips=4,batch_interval=0.01,max_batches_per_minute=1,max_retry_seconds=5); ctl.start()
    try:
        for i in range(8): ctl.submit(_FirewallRequest(f'8.8.8.{i+1}',100,'test',60,time.time()))
        end=time.time()+0.3
        while time.time()<end and len(fw.batches)<1: time.sleep(0.01)
        assert len(fw.batches)==1
    finally: ctl.stop()


def test_priority_queue_keeps_higher_score():
    fw=FakeFirewall(); ctl=FirewallController(fw,max_queue=2,max_batch_ips=2,batch_interval=1,max_batches_per_minute=1,max_retry_seconds=5)
    assert ctl.submit(_FirewallRequest('8.8.8.1',10,'low',60,time.time()))=='QUEUED'
    assert ctl.submit(_FirewallRequest('8.8.8.2',20,'mid',60,time.time()))=='QUEUED'
    assert ctl.submit(_FirewallRequest('8.8.8.3',90,'high',60,time.time()))=='QUEUED'
    assert ctl.queue_size()==2
    ips=[item[2].ip for item in ctl.heap]
    assert '8.8.8.3' in ips and '8.8.8.1' not in ips
    ctl.stop()


def test_nft_batch_is_single_subprocess(monkeypatch):
    import agentix.firewall as mod
    calls=[]
    class P: returncode=0; stderr=''
    monkeypatch.setattr(mod.subprocess,'run',lambda cmd,**kwargs:(calls.append((cmd,kwargs.get('input',''))) or P()))
    result=mod.NftFirewall().block_many(['8.8.8.8','1.1.1.1'],60)
    assert result.succeeded==2 and len(calls)==1 and calls[0][0][:3]==[mod.NFT_BIN,'-f','-']


def test_firewall_result_mailbox_is_bounded_without_loss():
    from agentix.engine import _BoundedFirewallResults, _FirewallRequest
    import threading
    box = _BoundedFirewallResults(2)
    now = time.time()
    items = [(_FirewallRequest(f"8.8.8.{i+1}", 100, "test", 60, now), True, "") for i in range(3)]
    assert box.put(items[0])
    assert box.put(items[1])
    done = threading.Event()
    def producer():
        assert box.put(items[2])
        done.set()
    t = threading.Thread(target=producer)
    t.start()
    time.sleep(0.03)
    assert not done.is_set()
    assert box.get_nowait()[0].ip == "8.8.8.1"
    t.join(1)
    assert done.is_set()
    assert box.get_nowait()[0].ip == "8.8.8.2"
    assert box.get_nowait()[0].ip == "8.8.8.3"
    assert box.overflow == 0


def test_firewall_shedding_is_aggregated_not_logged_per_ip(caplog):
    from agentix.engine import FirewallController, _FirewallRequest
    import logging
    class F:
        def block_many(self, ips, timeout_seconds):
            raise RuntimeError('synthetic')
    c=FirewallController(F(), max_queue=2, max_batch_ips=1, batch_interval=10, max_batches_per_minute=1, max_retry_seconds=1)
    with caplog.at_level(logging.WARNING, logger='agentix'):
        for i in range(20):
            c.submit(_FirewallRequest(f'8.8.4.{i+1}', 1, 'test', 60, 0))
    snap=c.shedding_snapshot()
    assert snap['total_shed'] > 0
    assert snap['queue'] == 2
    assert sum(1 for r in caplog.records if 'FIREWALL_SHEDDING' in r.message) == 1
    c.stop()



def test_nft_duplicate_batch_does_not_claim_partial_success(monkeypatch):
    import agentix.firewall as mod
    calls = []
    batch_calls = 0
    class P:
        def __init__(self, code, stderr=''):
            self.returncode = code
            self.stderr = stderr
    def fake_run(cmd, **kwargs):
        nonlocal batch_calls
        calls.append(cmd)
        if cmd[:3] == [mod.NFT_BIN, '-f', '-']:
            batch_calls += 1
            if batch_calls == 1:
                return P(1, 'Error: File exists\n')
            return P(0, '')
        ip = cmd[7]
        return P(0 if ip == '8.8.8.8' else 1,
                 '' if ip == '8.8.8.8' else 'Error: No such file or directory\n')
    monkeypatch.setattr(mod.subprocess, 'run', fake_run)
    fw = mod.NftFirewall()
    result = fw.block_many(['8.8.8.8', '1.1.1.1'], 60)
    assert result.attempted == 2
    assert result.succeeded == 2
    assert result.already_present == 0
    assert result.successful_ips == ('8.8.8.8', '1.1.1.1')
    assert batch_calls == 3


def test_nft_real_batch_failure_is_not_reported_as_success(monkeypatch):
    import agentix.firewall as mod
    class P:
        returncode = 1
        stderr = 'Error: permission denied\n'
    monkeypatch.setattr(mod.subprocess, 'run', lambda cmd, **kwargs: P())
    with pytest.raises(RuntimeError):
        mod.NftFirewall().block_many(['8.8.8.8'], 60)
