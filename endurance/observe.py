"""Four hours of bounded synthetic telemetry and local read-only MCP calls."""
import contextlib, json, os, platform, queue, socket, sqlite3, subprocess, sys
import tempfile, threading, time, urllib.request, collections
from pathlib import Path
import psutil

sys.path.insert(0, str(Path.cwd()))
clock = time.monotonic
duration = 14520 if "--mobile" in sys.argv else 14400
live = sys.platform.startswith("linux") and "--fixture" not in sys.argv
gateway = str(Path("gateway.exe").resolve())
out = Path("reports")
out.mkdir(exist_ok=True)
counts = collections.Counter()
samples = collections.defaultdict(list)
children = {}
stack = contextlib.ExitStack()
url = "http://127.0.0.1:8765/mcp"
headers = {"Accept":"application/json, text/event-stream", "Content-Type":"application/json"}
tools = ["agentix_status","agentix_health","agentix_shadow_summary"]
pytools = ["agentix_status","agentix_actor","agentix_patterns"]

def stop(p):
    if p.poll() is None:
        p.terminate()
        try: p.wait(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()

def start(label, cmd, pipe=False):
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE if pipe else None,
                         stdout=subprocess.PIPE if pipe else None, text=True)
    stack.callback(stop,p)
    children[label] = psutil.Process(p.pid)
    if pipe:
        responses = queue.Queue()
        def pump():
            for line in p.stdout:
                responses.put(line)
        threading.Thread(target=pump,daemon=True).start()
        def call(data):
            p.stdin.write(data.decode()+"\n")
            p.stdin.flush()
            return json.loads(responses.get(timeout=5))
        return call
    return p

def http(data):
    with urllib.request.urlopen(urllib.request.Request(url,data,headers),timeout=4) as r:
        assert r.status==200 and r.headers["Cache-Control"]=="no-store"
        return json.load(r)

def exercise(channel,call,i):
    name = (pytools if channel=="python" else tools)[i%3]
    args = {"ip":"192.0.2.1"} if name=="agentix_actor" else {}
    req = dict(jsonrpc="2.0",id=i+1,method="tools/call",params=dict(name=name,arguments=args))
    t = clock()
    r = call(json.dumps(req).encode())
    assert r.get("id")==i+1 and not r.get("error") and not r["result"].get("isError"), str(r)[:180]
    value = json.loads(r["result"]["content"][0]["text"])
    if name=="agentix_status":
        assert value["enforcement_enabled"] is False
        assert value.get("runtime",value)["state"]=="running"
    elif name=="agentix_health":
        assert value["state"]=="running" and value["status_fresh"]
        if os.name!="nt": assert value["ok"]
        elif not value["ok"]: counts["windows_pid_unconfirmed"]+=1
    elif name=="agentix_shadow_summary":
        assert value["mode"]=="shadow" and value["bans"]==0
    elif name=="agentix_actor": assert value["state"] in ("actor","ghost","not_found")
    else: assert isinstance(value["patterns"],list)
    samples[channel].append((clock()-t)*1000)
    counts[channel+"_"+name]+=1

def fixture(n):
    temp = root/"next.json"
    temp.write_text(json.dumps(dict(pid=os.getpid(),state="running",updated_at=time.time(),
                   events_processed=n,enforcement_enabled=False,agentix_version="0.8.4",listeners_alive=True)))
    for i in range(25):
        try:
            temp.replace(status)
            return
        except PermissionError: time.sleep(.01)
    raise RuntimeError("fixture refresh failed")

def boot():
    global daemon, sender, Event
    from agentix.events import Event
    cfg = Path("config.toml").read_text().replace("/run/agentix",str(root)).replace("/var/lib/agentix",str(root))
    cfg = cfg.replace("ssh_enabled = true","ssh_enabled = false").replace("load_enabled = true","load_enabled = false")
    cfg = cfg.replace("honey_sender_uid = 65534","honey_sender_uid = "+str(os.getuid()))
    assert "enforcement_enabled = false" in cfg
    config = root/"ci.toml"
    config.write_text(cfg)
    daemon = start("core",[sys.executable,"-m","agentix.main",str(config)])
    sender = stack.enter_context(socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM))
    sender.settimeout(1)
    for _ in range(200):
        assert daemon.poll() is None
        if status.exists() and json.loads(status.read_text()).get("listeners_alive"): break
        time.sleep(.1)
    else: raise RuntimeError("listeners not ready")
    return start("python",[sys.executable,"-m","mcp.server","--config",str(config)],True)

def batch(tick):
    # Records only. No IP traffic. One known candidate fixture from test_engine per minute.
    n = (5,20,45,10)[(tick//600)%4]
    for j in range(n):
        k = counts["sent"]
        ip = "192.0.2."+str(1+k%200) if k%2==0 else "2001:db8::"+format(1+k%200,"x")
        lane = "honey/events.sock"
        ev = Event(time.time(),"honey_api",ip,method="GET",path="/status",status=200)
        if tick%300==0 and j==0:
            lane = "host/critical.sock"
            ev = Event(time.time(),"honeypot_port","8.8.8.8",path="tcp/22222")
        elif j==3 and tick%10==0:
            lane = "honey/critical.sock"
            ev = Event(time.time(),"honey_api",ip,path="/test",hinted_pattern="admin_targeting")
        sender.sendto(ev.to_json().encode(),str(root/lane))
        counts["sent"]+=1

def checkpoint(elapsed):
    st = json.loads(status.read_text())
    assert st["enforcement_enabled"] is False and st["state"]=="running"
    if live:
        assert st["listeners_alive"] and not st["bans"] and not st["firewall"]["applied"]
        assert time.time()-st["updated_at"]<30
    metrics={}
    for name,p in children.items():
        cpu=p.cpu_times()
        metrics[name]=dict(rss=p.memory_info().rss,cpu_s=round(cpu.user+cpu.system,3),
                           handles=p.num_handles() if os.name=="nt" else p.num_fds(),threads=p.num_threads())
    windows={}
    for name,x in samples.items():
        v=sorted(x)
        if v: windows[name]=[round(v[int(q*(len(v)-1))],3) for q in (.5,.95,.99,1)]
        x.clear()
    record=dict(seconds=round(elapsed,2),utc=time.strftime("%FT%TZ",time.gmtime()),host=platform.platform(),
             live_core=live,counts=dict(counts),processes=metrics,ms_p50_p95_p99_max=windows,status=st)
    with (out/"minutes.jsonl").open("a") as f: print(json.dumps(record),file=f)
    print(record["utc"],record["seconds"],counts["sent"],st["events_processed"],metrics,windows,flush=True)
    return st

with stack:
    root=Path(stack.enter_context(tempfile.TemporaryDirectory()))
    status=root/"status.json"
    os.environ.update(AGENTIX_STATUS_PATH=str(status),AGENTIX_MCP_ADDR="127.0.0.1:8765",AGENTIX_MCP_TRANSPORT="stdio")
    channels={}
    if live: channels["python"]=boot()
    else: fixture(0)
    channels["stdio"]=start("stdio",[gateway],True)
    os.environ["AGENTIX_MCP_TRANSPORT"]="http"
    start("http",[gateway])
    channels["http"]=http
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1",8765),timeout=.2): break
        except OSError: time.sleep(.1)
    print("READY",platform.platform(),live,flush=True)
    (out/"ready").touch()
    begin=clock()
    tick=0
    due=60
    while (elapsed:=clock()-begin)<duration:
        t=clock()
        if live: batch(tick)
        elif tick%5==0: fixture(tick)
        for channel,call in channels.items():
            try: exercise(channel,call,tick)
            except Exception as e:
                counts["errors"]+=1
                if counts["errors"]<=20: print(channel,repr(e),flush=True)
                if counts["errors"]>=100: raise
        if elapsed>=due:
            checkpoint(elapsed)
            due+=60
        tick+=1
        time.sleep(max(0,.2-(clock()-t)))
    if live: time.sleep(7)
    st=checkpoint(clock()-begin)
    if live:
        stop(daemon)
        assert daemon.returncode==0
        with sqlite3.connect(root/"agentix.db") as db:
            assert db.execute("pragma integrity_check").fetchall()==[("ok",)]
        assert json.loads(status.read_text())["state"]=="stopped"
        print("SQLite integrity and shutdown OK")
        assert st["candidate_bans"]>0 and st["events_processed"]==counts["sent"]
        assert not any(st[k] for k in ["processing_errors","storage_shed","firewall_shed","stats_flush_shed"])
        assert st["ingress"]["received"]==counts["sent"] and st["ingress"]["invalid"]==0
    assert tick>=duration and not counts["errors"]
    print("Completed",dict(counts))

