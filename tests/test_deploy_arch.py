import os
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "deploy/select-mcp-binary.sh"


def _run_selector(bin_dir, arch):
    return subprocess.run(
        ["bash", str(HELPER), str(bin_dir), arch],
        capture_output=True,
        text=True,
        check=False,
    )


def _fake_binary(bin_dir, name, content):
    path = bin_dir / name
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)
    return path


def test_selector_uses_linux_amd64_binary(tmp_path):
    _fake_binary(tmp_path, "agentix-mcp-linux-amd64", "amd64")
    _fake_binary(tmp_path, "agentix-mcp-linux-arm64", "arm64")

    result = _run_selector(tmp_path, "x86_64")

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "agentix-mcp-linux-amd64"
    assert (tmp_path / "agentix-mcp").read_text() == "amd64"


def test_selector_uses_linux_arm64_binary(tmp_path):
    _fake_binary(tmp_path, "agentix-mcp-linux-amd64", "amd64")
    _fake_binary(tmp_path, "agentix-mcp-linux-arm64", "arm64")

    result = _run_selector(tmp_path, "aarch64")

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "agentix-mcp-linux-arm64"
    assert (tmp_path / "agentix-mcp").read_text() == "arm64"


def test_selector_rejects_unsupported_architecture(tmp_path):
    result = _run_selector(tmp_path, "riscv64")

    assert result.returncode != 0
    assert "Unsupported Linux architecture" in result.stderr
    assert not (tmp_path / "agentix-mcp").exists()


def test_selector_rejects_missing_architecture_binary(tmp_path):
    result = _run_selector(tmp_path, "aarch64")

    assert result.returncode != 0
    assert "required MCP binary is missing" in result.stderr
    assert not (tmp_path / "agentix-mcp").exists()


def test_systemd_uses_architecture_neutral_binary_path():
    unit = (ROOT / "systemd/agentix-mcp.service").read_text(encoding="utf-8")

    assert "ExecStart=/opt/agentix/bin/agentix-mcp\n" in unit
    assert "agentix-mcp-linux-amd64" not in unit


def test_installer_selects_binary_before_enabling_mcp():
    setup = (ROOT / "deploy/setup.sh").read_text(encoding="utf-8")

    selector = setup.index(
        'bash "$ROOT/deploy/select-mcp-binary.sh" "$INSTALL_DIR/bin"'
    )
    enable = setup.index("systemctl enable --now agentix-mcp.service")

    assert selector < enable


def test_build_definitions_include_both_linux_architectures():
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    ci = (ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")

    assert "GOARCH=amd64" in makefile
    assert "GOARCH=arm64" in makefile
    assert "agentix-mcp-linux-amd64" in makefile
    assert "agentix-mcp-linux-arm64" in makefile

    assert "GOARCH=amd64" in ci
    assert "GOARCH=arm64" in ci
    assert "agentix-mcp-linux-arm64" in ci
