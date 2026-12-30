"""Observe planned restarts, including a systemd-compatible local notification socket."""
import json, os, socket, sqlite3, subprocess, sys, tempfile, time
from pathlib import Path
sys.path.insert(0,str(Path.cwd()))
from agentix.client import NonBlockingUnixDatagramClient
from agentix.events import Event

with tempfile.TemporaryDirectory(dir="/tmp") as name, socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as notifications:
    root=Path(name)
    addr=str(root/"notify.sock")
    notifications.bind(addr)
    notifications.settimeout(4)
    config=root/"ci.toml"
    cfg=Path("config.toml").read_text().replace("/run/agentix",name).replace("/var/lib/agentix",name)
    cfg=cfg.replace("ssh_enabled = true","ssh_enabled = false").replace("load_enabled = true","load_enabled = false")
    config.write_text(cfg.replace("honey_sender_uid = 65534","honey_sender_uid = "+str(os.getuid())))
    assert "enforcement_enabled = false" in cfg
    env=dict(os.environ,NOTIFY_SOCKET=addr,WATCHDOG_USEC="4000000",AGENTIX_STATUS_PATH=str(root/"status.json"))
    client=NonBlockingUnixDatagramClient({"normal":str(root/"honey/events.sock")})
    def send():
        return client.send(Event(time.time(),"honey_api","192.0.2.1",method="GET",path="/status",status=200),"normal")
    def health():
        request={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"agentix_health","arguments":{}}}
        line=subprocess.check_output(["./gateway.exe"],input=json.dumps(request)+"\n",text=True,env=env,timeout=5)
        return json.loads(json.loads(line)["result"]["content"][0]["text"])
    for i in range(3):
        assert not send()
        proc=subprocess.Popen([sys.executable,"-m","agentix.main",str(config)],env=env)
        try:
            seen=set()
            deadline=time.monotonic()+12
            while not {"READY=1","WATCHDOG=1"}<=seen:
                assert time.monotonic()<deadline
                seen.update(notifications.recv(2048).decode().splitlines())
            assert health()["ok"]
            assert send()
            deadline=time.monotonic()+12
            while True:
                s=json.loads((root/"status.json").read_text())
                if s["pid"]==proc.pid and s["events_processed"]==1: break
                assert time.monotonic()<deadline
                time.sleep(.2)
            assert s["listeners_alive"] and s["ingress"]["received"]==1 and s["processing_errors"]==0
        finally:
            proc.terminate()
            proc.wait(timeout=10)
        state=health()
        assert proc.returncode==0 and state["state"]=="stopped" and not state["ok"]
        print("Cycle",i+1,"ready, watchdog, local event, graceful stop, gateway states OK")
    client.close()
    assert client.dropped["receiver_missing"]==3
    with sqlite3.connect(root/"agentix.db") as db:
        assert db.execute("pragma integrity_check").fetchall()==[("ok",)]
    print("Three expected missing-receiver counters and SQLite integrity OK")
