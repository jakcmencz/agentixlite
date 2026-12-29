import json
import os
import subprocess
import sys
from pathlib import Path


def write_config(tmp_path):
    src = Path("config.toml").read_text(encoding="utf-8")
    src = src.replace('/var/lib/agentix/agentix.db', str(tmp_path / 'agentix.db'))
    src = src.replace('/var/lib/agentix/fingerprint.key', str(tmp_path / 'fingerprint.key'))
    src = src.replace('/var/lib/agentix/reports', str(tmp_path / 'reports'))
    src = src.replace('/run/agentix/status.json', str(tmp_path / 'status.json'))
    src = src.replace('/run/agentix/honey/events.sock', str(tmp_path / 'events.sock'))
    src = src.replace('/run/agentix/honey/critical.sock', str(tmp_path / 'honey.sock'))
    src = src.replace('/run/agentix/host/critical.sock', str(tmp_path / 'host.sock'))
    path = tmp_path / 'config.toml'
    path.write_text(src, encoding='utf-8')
    return path


def run_mcp(config, messages):
    payload = ''.join(json.dumps(x, separators=(',', ':')) + '\n' for x in messages)
    proc = subprocess.run(
        [sys.executable, '-m', 'mcp.server', '--config', str(config)],
        input=payload,
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


def test_modern_discover_and_tools_list(tmp_path):
    cfg = write_config(tmp_path)
    modern = {'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': {}}
    out = run_mcp(cfg, [
        {'jsonrpc':'2.0','id':1,'method':'server/discover','params':{'_meta':modern}},
        {'jsonrpc':'2.0','id':2,'method':'tools/list','params':{'_meta':modern}},
    ])
    assert out[0]['result']['supportedVersions'][0] == '2026-07-28'
    assert out[0]['result']['resultType'] == 'complete'
    names = {tool['name'] for tool in out[1]['result']['tools']}
    assert names == {'agentix_status','agentix_actor','agentix_patterns'}
    assert out[1]['result']['resultType'] == 'complete'
    assert out[1]['_meta']['io.modelcontextprotocol/serverInfo']['version'] == '0.8.4'


def test_legacy_initialize_still_works(tmp_path):
    cfg = write_config(tmp_path)
    out = run_mcp(cfg, [{'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25'}}])
    assert out[0]['result']['protocolVersion'] == '2025-11-25'
    assert out[0]['result']['serverInfo']['name'] == 'agentix-lite-sentinel'


def test_modern_status_tool_is_read_only(tmp_path):
    cfg = write_config(tmp_path)
    modern = {'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': {}}
    out = run_mcp(cfg, [{'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'agentix_status','arguments':{},'_meta':modern}}])
    result = out[0]['result']
    assert result['resultType'] == 'complete'
    data = result['structuredContent']
    assert data['enforcement_enabled'] is False
    assert 'content' in result
