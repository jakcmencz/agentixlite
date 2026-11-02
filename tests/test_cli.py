from pathlib import Path
from agentix.cli import main


def test_cli_status(tmp_path, capsys):
    cfg=Path(tmp_path)/"config.toml"
    cfg.write_text((Path(__file__).parents[1]/"config.toml").read_text().replace("/run/agentix/events.sock",str(tmp_path/"events.sock")).replace("/run/agentix/honey-critical.sock",str(tmp_path/"honey-critical.sock")).replace("/run/agentix/host-critical.sock",str(tmp_path/"host-critical.sock")).replace("/var/lib/agentix/agentix.db",str(tmp_path/"db.sqlite")).replace("/var/lib/agentix/fingerprint.key",str(tmp_path/"fingerprint.key")).replace("/var/lib/agentix/reports",str(tmp_path/"reports")))
    assert main(["--config",str(cfg),"status"])==0
    assert "Agentix Lite Sentinel 0.8.2" in capsys.readouterr().out
