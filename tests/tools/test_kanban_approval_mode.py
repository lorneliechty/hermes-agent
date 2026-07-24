"""Profile-scoped unattended approval policy for headless Kanban workers."""

from contextlib import contextmanager
import json
import os
from unittest.mock import patch

import pytest

import tools.approval as approval


def test_default_config_fails_closed_for_unattended_kanban():
    from hermes_cli.config import DEFAULT_CONFIG

    assert DEFAULT_CONFIG["approvals"]["kanban_mode"] == "deny"


@pytest.fixture(autouse=True)
def _worker_context(monkeypatch):
    monkeypatch.setenv("HERMES_KANBAN_WORKER", "1")
    monkeypatch.setenv("HERMES_KANBAN_TASK", "test-task")
    monkeypatch.setenv("HERMES_PROFILE", "test-profile")
    monkeypatch.setenv("HERMES_HOME", "/tmp/test-profile")
    monkeypatch.delenv("HERMES_KANBAN_APPROVAL_MODE", raising=False)
    monkeypatch.delenv("HERMES_CRON_SESSION", raising=False)
    monkeypatch.delenv("HERMES_INTERACTIVE", raising=False)
    monkeypatch.delenv("HERMES_GATEWAY_SESSION", raising=False)
    monkeypatch.delenv("HERMES_EXEC_ASK", raising=False)
    monkeypatch.setattr(approval, "_YOLO_MODE_FROZEN", False)
    monkeypatch.setattr(approval, "is_current_session_yolo_enabled", lambda: False)
    monkeypatch.setattr(approval, "is_approved", lambda *_args: False)
    monkeypatch.setattr(approval, "_get_approval_config", lambda: {})
    token = approval._set_current_kanban_approval_authority(
        task_id="test-task",
        profile="test-profile",
        hermes_home="/tmp/test-profile",
        mode="deny",
    )
    try:
        yield
    finally:
        approval._reset_current_kanban_approval_authority(token)


@contextmanager
def _trusted_authority():
    token = approval._set_current_kanban_approval_authority(
        task_id="test-task",
        profile="test-profile",
        hermes_home="/tmp/test-profile",
        mode="trusted_approve",
    )
    try:
        yield
    finally:
        approval._reset_current_kanban_approval_authority(token)


def _combined(command: str) -> dict:
    with patch(
        "tools.tirith_security.check_command_security",
        return_value={"action": "allow", "findings": [], "summary": ""},
    ):
        return approval.check_all_command_guards(command, "local")


@pytest.mark.parametrize("config", [{}, {"kanban_mode": "deny"}])
def test_default_and_explicit_deny_block_all_recoverable_approval_paths(
    monkeypatch, config
):
    monkeypatch.setattr(approval, "_get_approval_config", lambda: config)

    shell = _combined("echo preparing && rm -rf /tmp/hermes-build")
    plugin = approval.request_tool_approval(
        "write_file", "plugin requires confirmation", rule_key="test"
    )
    code = approval.check_execute_code_guard("print('hello')", "local")

    assert shell["approved"] is False
    assert plugin["approved"] is False
    assert code["approved"] is False
    assert "kanban" in shell["message"].lower()
    assert "kanban" in plugin["message"].lower()
    assert "kanban" in code["message"].lower()


def test_trusted_approve_preapproves_mediated_but_not_arbitrary_code_paths(monkeypatch):
    with _trusted_authority():
        assert _combined("echo preparing && rm -rf /tmp/hermes-build")["approved"] is True
        assert approval.request_tool_approval(
            "write_file", "plugin requires confirmation", rule_key="test"
        )["approved"] is True
        result = approval.check_execute_code_guard("print('hello')", "local")
        assert result["approved"] is False
        assert "arbitrary" in result["message"].lower()


def test_plain_environment_markers_cannot_forge_trusted_authority(monkeypatch):
    monkeypatch.setenv("HERMES_KANBAN_TASK", "forged-task")
    monkeypatch.setenv("HERMES_PROFILE", "forged-profile")
    monkeypatch.setenv("HERMES_HOME", "/tmp/forged-profile")
    monkeypatch.setenv("HERMES_KANBAN_APPROVAL_MODE", "trusted_approve")
    monkeypatch.setenv("HERMES_GATEWAY_SESSION", "1")

    result = _combined("rm -rf /tmp/hermes-build")

    assert result["approved"] is False
    assert result.get("kanban_preapproved") is not True


def test_authority_is_bound_to_exact_task_profile_and_home(monkeypatch, tmp_path):
    profile_home = tmp_path / "profiles" / "elias"
    profile_home.mkdir(parents=True)
    monkeypatch.setenv("HERMES_KANBAN_TASK", "task-1")
    monkeypatch.setenv("HERMES_PROFILE", "elias")
    monkeypatch.setenv("HERMES_HOME", str(profile_home))
    token = approval._set_current_kanban_approval_authority(
        task_id="task-1",
        profile="elias",
        hermes_home=str(profile_home),
        mode="trusted_approve",
    )
    try:
        assert _combined("rm -rf /tmp/hermes-build")["approved"] is True

        monkeypatch.setenv("HERMES_PROFILE", "default")
        assert _combined("rm -rf /tmp/hermes-build")["approved"] is False

        monkeypatch.setenv("HERMES_PROFILE", "elias")
        monkeypatch.setenv("HERMES_KANBAN_TASK", "task-2")
        assert _combined("rm -rf /tmp/hermes-build")["approved"] is False

        monkeypatch.setenv("HERMES_KANBAN_TASK", "task-1")
        monkeypatch.setenv("HERMES_HOME", str(tmp_path / "profiles" / "other"))
        assert _combined("rm -rf /tmp/hermes-build")["approved"] is False
    finally:
        approval._reset_current_kanban_approval_authority(token)


@pytest.mark.parametrize(
    "command",
    [
        "echo preparing && rm -rf /",
        "echo preparing; shutdown -h now",
    ],
)
def test_trusted_approve_never_bypasses_hardline_compound_commands(
    monkeypatch, command
):
    with _trusted_authority():
        result = _combined(command)

    assert result["approved"] is False
    assert result.get("hardline") is True


def test_invalid_or_broad_approve_spelling_fails_closed(monkeypatch):
    monkeypatch.setenv("HERMES_KANBAN_APPROVAL_MODE", "approve")

    assert _combined("rm -rf /tmp/hermes-build")["approved"] is False


def test_trusted_approve_never_bypasses_profile_deny_rules(monkeypatch):
    monkeypatch.setattr(approval, "_match_user_deny_rule", lambda _cmd: "git push*")

    with _trusted_authority():
        result = _combined("git push --force origin main && echo done")

    assert result["approved"] is False
    assert result.get("user_deny") is True


@pytest.mark.parametrize(
    "code",
    [
        "import os; os.system('shutdown -h now')",
        "import subprocess; subprocess.run(['rm', '-rf', '/'])",
        "import shutil; shutil.rmtree('/')",
    ],
)
def test_trusted_approve_execute_code_never_bypasses_hardline_floor(
    monkeypatch, code
):
    with _trusted_authority():
        result = approval.check_execute_code_guard(code, "local")

    assert result["approved"] is False
    assert result.get("hardline") is True


def test_trusted_approve_execute_code_never_bypasses_profile_deny_rules(monkeypatch):
    monkeypatch.setattr(
        approval,
        "_match_user_deny_rule",
        lambda script: "secret-sync*" if "secret_sync" in script else None,
    )

    with _trusted_authority():
        result = approval.check_execute_code_guard(
            "from ops import secret_sync; secret_sync()", "local"
        )

    assert result["approved"] is False
    assert result.get("user_deny") is True


@pytest.mark.parametrize(
    "code",
    [
        "import os; cmd = 'shutdown ' + '-h now'; os.system(cmd)",
        "import subprocess; argv = ['rm', '-rf']; argv.append('/'); subprocess.run(argv)",
        "import shutil; remove = shutil.rmtree; remove('/')",
        "import os; getattr(os, 'system')('shutdown ' + '-h now')",
    ],
)
def test_trusted_approve_blocks_dynamic_execute_code_without_executing_it(code):
    with _trusted_authority():
        result = approval.check_execute_code_guard(code, "local")

    assert result["approved"] is False
    assert "arbitrary" in result["message"].lower()


@pytest.mark.skipif(not hasattr(os, "fork"), reason="fork is unavailable")
def test_trusted_authority_is_not_inherited_by_forked_descendant():
    read_fd, write_fd = os.pipe()
    with _trusted_authority():
        pid = os.fork()
        if pid == 0:
            os.close(read_fd)
            try:
                result = _combined("echo preparing && rm -rf /tmp/hermes-build")
                os.write(write_fd, json.dumps(result).encode("utf-8"))
            finally:
                os.close(write_fd)
            os._exit(0)

        os.close(write_fd)
        payload = os.read(read_fd, 65536)
        os.close(read_fd)
        _, status = os.waitpid(pid, 0)

    assert os.waitstatus_to_exitcode(status) == 0
    result = json.loads(payload)
    assert result["approved"] is False
    assert result.get("kanban_preapproved") is not True
