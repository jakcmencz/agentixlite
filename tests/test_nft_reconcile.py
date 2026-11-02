import os
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "tools/nft-reconcile.sh"


def _fake_nft(tmp_path, *, table_exists=True, missing=None, bad_hook=None, bad_rule=None, table_list_error=None):
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    log = tmp_path / "nft.log"
    checked = tmp_path / "checked.nft"
    applied = tmp_path / "applied.nft"

    stub = fake_bin / "nft"
    stub.write_text(
        r'''#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >> "$NFT_LOG"

if [[ "$1" == "list" && "$2" == "tables" ]]; then
    if [[ "$NFT_TABLE_LIST_ERROR" != "__none__" ]]; then
        echo "$NFT_TABLE_LIST_ERROR" >&2
        exit 1
    fi

    if [[ "$NFT_TABLE_EXISTS" == "true" ]]; then
        echo "table inet agentix {"
    else
        echo "table inet unrelated {"
    fi
    exit 0
fi

if [[ "$1" == "list" && "$2" == "table" ]]; then
    [[ "$NFT_TABLE_EXISTS" == "true" ]] || exit 1
    echo "table inet agentix {"
    exit 0
fi

if [[ "$1" == "list" && "$2" == "set" ]]; then
    [[ "$3 $4 $5" != "$NFT_MISSING" ]] || exit 1
    if [[ "$5" == "blocked_ipv4" ]]; then
        echo "set blocked_ipv4 { type ipv4_addr flags timeout size 10000 gc-interval 30s }"
    else
        echo "set blocked_ipv6 { type ipv6_addr flags timeout size 10000 gc-interval 30s }"
    fi
    exit 0
fi

if [[ "$1" == "list" && "$2" == "chain" ]]; then
    if [[ "$5" == "$NFT_BAD_HOOK" ]]; then
        hook="output"
        priority="0"
    elif [[ "$5" == "input_guard" ]]; then
        hook="input"
        priority="-200"
    else
        hook="forward"
        priority="-200"
    fi

    printf "table inet agentix {\\n chain %s {\\n type filter hook %s priority %s; policy accept;\\n" "$5" "$hook" "$priority"

    if [[ "$5" == "$NFT_UNKNOWN_RULE_CHAIN" ]]; then
        printf " tcp dport 22 accept\\n"
    fi

    printf " }\\n}\\n"
    exit 0
fi

if [[ "$1" == "-c" && "$2" == "-f" ]]; then
    cp "$3" "$NFT_CHECKED"
    exit 0
fi

if [[ "$1" == "-f" ]]; then
    cp "$2" "$NFT_APPLIED"
    exit 0
fi

echo "unexpected nft arguments: $*" >&2
exit 90
''',
        encoding="utf-8",
    )
    stub.chmod(0o755)

    env = os.environ.copy()
    env["NFT_BIN"] = str(stub)
    env["NFT_LOG"] = str(log)
    env["NFT_TABLE_EXISTS"] = "true" if table_exists else "false"
    env["NFT_TABLE_LIST_ERROR"] = table_list_error or "__none__"
    env["NFT_MISSING"] = missing or "__none__"
    env["NFT_BAD_HOOK"] = bad_hook or "__none__"
    env["NFT_UNKNOWN_RULE_CHAIN"] = bad_rule or "__none__"
    env["NFT_CHECKED"] = str(checked)
    env["NFT_APPLIED"] = str(applied)

    ruleset = tmp_path / "agentix.nft"
    ruleset.write_text(
        "table inet agentix { }\n",
        encoding="utf-8",
    )

    return env, log, checked, applied, ruleset


def _run_reconcile(tmp_path, **kwargs):
    env, log, checked, applied, ruleset = _fake_nft(
        tmp_path, **kwargs
    )
    result = subprocess.run(
        ["bash", str(HELPER), str(ruleset)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    return result, log, checked, applied


def test_missing_table_validates_and_applies_complete_ruleset(tmp_path):
    result, log, checked, applied = _run_reconcile(
        tmp_path, table_exists=False
    )

    assert result.returncode == 0, result.stderr
    assert checked.read_text() == applied.read_text()
    assert "list tables" in log.read_text()
    assert "-c -f" in log.read_text()
    assert "-f " in log.read_text()


def test_existing_table_reconciles_agentix_chains_only(tmp_path):
    result, log, checked, applied = _run_reconcile(tmp_path)

    assert result.returncode == 0, result.stderr

    batch = applied.read_text()
    assert "flush chain inet agentix input_guard" in batch
    assert "flush chain inet agentix forward_guard" in batch

    assert "ip saddr @blocked_ipv4 drop" in batch
    assert "ip6 saddr @blocked_ipv6 drop" in batch

    assert "flush set" not in batch
    assert "delete table" not in batch
    assert "delete set" not in batch

    calls = log.read_text().splitlines()
    check_index = next(i for i, call in enumerate(calls) if call.startswith("-c -f"))
    apply_index = next(i for i, call in enumerate(calls) if call.startswith("-f "))
    assert check_index < apply_index
    assert checked.read_text() == batch


def test_existing_table_missing_set_fails_without_modification(tmp_path):
    result, log, checked, applied = _run_reconcile(
        tmp_path, missing="inet agentix blocked_ipv4"
    )

    assert result.returncode != 0
    assert "blocked_ipv4" in result.stderr
    assert not applied.exists()


def test_existing_table_wrong_chain_hook_fails_without_modification(tmp_path):
    result, log, checked, applied = _run_reconcile(
        tmp_path, bad_hook="input_guard"
    )

    assert result.returncode != 0
    assert "input_guard" in result.stderr
    assert not applied.exists()


def test_existing_table_unmanaged_rule_is_preserved_by_refusing_reconcile(tmp_path):
    result, log, checked, applied = _run_reconcile(
        tmp_path, bad_rule="input_guard"
    )

    assert result.returncode != 0
    assert "unmanaged rules detected" in result.stderr
    assert "tcp dport 22 accept" in result.stderr
    assert not applied.exists()


def test_setup_uses_shared_nft_reconciliation_helper():
    setup = (ROOT / "deploy/setup.sh").read_text(encoding="utf-8")

    assert 'bash "$ROOT/tools/nft-reconcile.sh" /etc/agentix/agentix.nft' in setup
    assert "if ! nft list table inet agentix" not in setup


def test_systemd_preflight_uses_same_reconciliation_helper():
    preflight = (ROOT / "tools/nft-preflight.sh").read_text(encoding="utf-8")

    assert 'nft-reconcile.sh" /etc/agentix/agentix.nft' in preflight


def test_table_listing_permission_error_aborts_without_applying(tmp_path):
    env, log, checked, applied, ruleset = _fake_nft(
        tmp_path,
        table_exists=False,
        table_list_error="Error: Operation not permitted",
    )

    result = subprocess.run(
        ["bash", str(HELPER), str(ruleset)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )

    assert result.returncode != 0
    assert "unable to inspect existing Agentix table" in result.stderr
    assert not checked.exists()
    assert not applied.exists()


def test_existing_table_reconcile_is_idempotent(tmp_path):
    env, log, checked, applied, ruleset = _fake_nft(tmp_path)
    command = ["bash", str(HELPER), str(ruleset)]

    first = subprocess.run(
        command, capture_output=True, text=True, env=env, check=False
    )
    assert first.returncode == 0, first.stderr
    first_batch = applied.read_text(encoding="utf-8")

    second = subprocess.run(
        command, capture_output=True, text=True, env=env, check=False
    )
    assert second.returncode == 0, second.stderr

    second_batch = applied.read_text(encoding="utf-8")
    assert second_batch == first_batch

    calls = log.read_text(encoding="utf-8").splitlines()
    assert sum(call.startswith("-c -f") for call in calls) == 2
    assert sum(call.startswith("-f ") for call in calls) == 2
