import subprocess
from pathlib import Path
import yaml


def test_compiles():
    result=subprocess.run(["python3","-m","compileall","-q","agentix","honey_api","tools"],cwd=Path(__file__).parents[1])
    assert result.returncode==0


def test_compose_parses():
    data=yaml.safe_load((Path(__file__).parents[1]/"docker-compose.yml").read_text())
    assert "honey-api" in data["services"]
    assert data["services"]["honey-api"]["cap_drop"] == ["ALL"]
