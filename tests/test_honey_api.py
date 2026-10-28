from fastapi.testclient import TestClient
import socket
from ipaddress import ip_network
from starlette.requests import Request
import honey_api.app as mod


def test_health():
    with TestClient(mod.app) as client: assert client.get('/health').json()=={'status':'ok'}


def test_admin_uses_honey_critical_socket(tmp_path, monkeypatch):
    critical, normal = str(tmp_path/'hc.sock'), str(tmp_path/'n.sock')
    cs=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); cs.bind(critical); cs.settimeout(1)
    ns=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); ns.bind(normal); ns.settimeout(1)
    monkeypatch.setattr(mod,'HONEY_CRITICAL_SOCKET_PATH',critical); monkeypatch.setattr(mod,'NORMAL_SOCKET_PATH',normal)
    with TestClient(mod.app) as client: assert client.get('/api/v2/admin/config',headers={'X-Forwarded-For':'8.8.8.8'}).status_code==403
    payload=cs.recv(8192).decode(); assert '8.8.8.8' not in payload and 'admin_config_probe' in payload
    cs.close(); ns.close()


def test_xff_requires_trusted_proxy(monkeypatch):
    scope={'type':'http','method':'GET','path':'/','query_string':b'','headers':[(b'x-forwarded-for',b'8.8.8.8')],'client':('10.0.0.5',1234),'server':('127.0.0.1',80),'scheme':'http','root_path':'','http_version':'1.1'}
    req=Request(scope); monkeypatch.setattr(mod,'TRUSTED_PROXY_NETWORKS',tuple()); assert mod._client_ip(req)=='10.0.0.5'
    monkeypatch.setattr(mod,'TRUSTED_PROXY_NETWORKS',(ip_network('10.0.0.0/8'),)); assert mod._client_ip(req)=='8.8.8.8'


def test_xff_uses_nearest_untrusted_hop(monkeypatch):
    scope={'type':'http','method':'GET','path':'/','query_string':b'','headers':[(b'x-forwarded-for',b'1.2.3.4, 10.0.0.9, 10.0.0.10')],'client':('10.0.0.10',1234),'server':('127.0.0.1',80),'scheme':'http','root_path':'','http_version':'1.1'}
    req=Request(scope); monkeypatch.setattr(mod,'TRUSTED_PROXY_NETWORKS',(ip_network('10.0.0.0/8'),)); assert mod._client_ip(req)=='1.2.3.4'


def test_query_sqli_is_detected_but_not_stored(tmp_path, monkeypatch):
    normal=str(tmp_path/'n.sock'); cs=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); cs.bind(normal); cs.settimeout(1)
    hs=str(tmp_path/'hc.sock'); hc=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); hc.bind(hs); hc.settimeout(1)
    monkeypatch.setattr(mod,'NORMAL_SOCKET_PATH',normal); monkeypatch.setattr(mod,'HONEY_CRITICAL_SOCKET_PATH',hs)
    with TestClient(mod.app) as client: client.get('/search?x=union%20select')
    payload=hc.recv(8192).decode(); assert 'sqli_probe' in payload and 'union' not in payload
    cs.close(); hc.close()
