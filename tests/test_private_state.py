"""Local state must be private even when the caller uses a permissive umask."""

import os
import stat
from unittest.mock import patch

import pytest

from mcp_cloak.audit import AuditLog
from mcp_cloak.cli import main
from mcp_cloak.vault import Vault


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX mode bits")
def test_vault_and_audit_created_private(tmp_path):
    vault = tmp_path / "vault.json"
    audit = tmp_path / "audit.jsonl"
    previous = os.umask(0o022)
    try:
        Vault(vault).placeholder_for("private fixture", "TEST")
        AuditLog(audit).record(direction="to_downstream", cls="TEST",
                               placeholder="⟪TEST_1⟫", value_len=15)
    finally:
        os.umask(previous)
    for path in (vault, audit):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_vault_does_not_overwrite_unrelated_temp_file(tmp_path):
    leftover = tmp_path / "vault.json.tmp"
    leftover.write_text("unrelated")
    path = tmp_path / "vault.json"
    token = Vault(path).placeholder_for("private fixture", "TEST")
    assert leftover.read_text() == "unrelated"
    assert Vault(path).reveal(token) == "private fixture"


def test_wrapping_does_not_log_arguments(tmp_path, capsys):
    with patch("mcp_cloak.cli.Proxy.run", return_value=0):
        assert main(["--state-dir", str(tmp_path), "wrap", "--",
                     "demo", "--token", "private-fixture"]) == 0
    assert "private-fixture" not in capsys.readouterr().err


@pytest.mark.parametrize("contents", [
    "{", "{}", "null",
    '{"placeholders":{"⟪TEST_1⟫":"existing"},"counters":{}}',
])
def test_corrupted_vault_cannot_be_replaced(tmp_path, contents):
    path = tmp_path / "vault.json"
    path.write_text(contents, encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid vault"):
        Vault(path)
    assert path.read_text(encoding="utf-8") == contents


def test_retry_after_persistence_failure(tmp_path):
    path = tmp_path / "vault.json"
    vault = Vault(path)
    with patch.object(vault, "_persist", side_effect=OSError("disk full")):
        with pytest.raises(OSError):
            vault.placeholder_for("private fixture", "TEST")
    assert vault.reveal("⟪TEST_1⟫") is None
    token = vault.placeholder_for("private fixture", "TEST")
    assert token == "⟪TEST_1⟫"
    assert Vault(path).reveal(token) == "private fixture"


def test_invalid_placeholder_type_rejected_before_persistence(tmp_path):
    path = tmp_path / "vault.json"
    with pytest.raises(ValueError, match="placeholder class"):
        Vault(path).placeholder_for("private fixture", "invalid class")
    assert not path.exists()
