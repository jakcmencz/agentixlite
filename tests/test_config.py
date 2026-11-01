from pathlib import Path
import pytest
from agentix.config import load_config


def test_config_loads():
    cfg = load_config(Path(__file__).parents[1] / 'config.toml')
    assert cfg.enforcement_enabled is False
    assert cfg.honey_critical_queue_max_events == 256
    assert cfg.host_critical_queue_max_events == 256


def test_thresholds_are_monotonic(tmp_path):
    p = tmp_path / 'c.toml'
    p.write_text((Path(__file__).parents[1] / 'config.toml').read_text().replace('observe_below = 40', 'observe_below = 50').replace('rate_limit_at = 40', 'rate_limit_at = 40'))
    with pytest.raises(ValueError):
        load_config(p)


def test_ghost_restore_score_must_stay_below_ban_threshold(tmp_path):
    p = Path(tmp_path) / 'c.toml'
    p.write_text((Path(__file__).parents[1] / 'config.toml').read_text().replace('ghost_restore_max_score = 20.0', 'ghost_restore_max_score = 80.0'))
    with pytest.raises(ValueError, match='ghost_restore_max_score'):
        load_config(p)


def test_release_version_is_081():
    from agentix import __release_date__, __version__
    assert __version__ == "0.8.1"
    assert __release_date__ == "2026-10-03"
