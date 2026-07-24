from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest


def _make_task(kb, *, assignee: str):
    return kb.Task(
        id="t_spawn_tools",
        title="spawn tools",
        body=None,
        assignee=assignee,
        status="running",
        priority=0,
        created_by="test",
        created_at=1,
        started_at=None,
        completed_at=None,
        workspace_kind="dir",
        workspace_path=None,
        claim_lock="lock",
        claim_expires=None,
        tenant=None,
        current_run_id=7,
    )


def test_default_spawn_pins_assignee_profile_cli_toolsets(monkeypatch, tmp_path):
    """Manual profile assignment should keep that profile's CLI tools.

    Regression guard for dispatcher-spawned workers that boot with
    HERMES_KANBAN_TASK: the worker must not collapse to only kanban lifecycle
    tools when the assigned profile's top-level ``toolsets`` is the default
    composite. The spawned CLI gets an explicit --toolsets pin resolved from
    platform_toolsets.cli; model_tools appends task-scoped kanban tools later.
    """
    root = tmp_path / ".hermes"
    profile = root / "profiles" / "elias"
    profile.mkdir(parents=True)
    profile.joinpath("config.yaml").write_text(
        """
platform_toolsets:
  cli:
    - clarify
    - code_execution
    - delegation
    - file
    - memory
    - session_search
    - skills
    - terminal
    - web
toolsets:
  - hermes-cli
agent:
  disabled_toolsets: []
""".lstrip(),
        encoding="utf-8",
    )
    root.joinpath("config.yaml").write_text("toolsets:\n  - kanban\n", encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(root))

    from hermes_cli import kanban_db as kb

    monkeypatch.setattr(kb, "_resolve_hermes_argv", lambda: ["hermes"])

    captured = {}

    class FakeProc:
        pid = 4242

    def fake_popen(cmd, *args, **kwargs):
        captured["cmd"] = list(cmd)
        captured["env"] = dict(kwargs.get("env") or {})
        captured["cwd"] = kwargs.get("cwd")
        return FakeProc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    pid = kb._default_spawn(_make_task(kb, assignee="elias"), str(workspace))

    assert pid == 4242
    assert captured["env"]["HERMES_HOME"] == str(profile)
    assert captured["env"]["HERMES_KANBAN_TASK"] == "t_spawn_tools"
    assert "--toolsets" in captured["cmd"]
    pinned = captured["cmd"][captured["cmd"].index("--toolsets") + 1].split(",")
    for required in ("terminal", "web", "file", "skills", "code_execution", "delegation"):
        assert required in pinned


def test_default_spawn_never_boots_the_tui(monkeypatch, tmp_path):
    """Workers are headless: an inherited HERMES_TUI=1 (or a TUI-default
    config) must not send the quiet chat run into the Ink TUI, whose no-TTY
    bail-out exits 0 without doing the task — every attempt then ends in
    "protocol violation". The spawn pins --cli (highest-precedence interface
    flag) and strips HERMES_TUI from the child env."""
    root = tmp_path / ".hermes"
    (root / "profiles" / "elias").mkdir(parents=True)
    root.joinpath("config.yaml").write_text("display:\n  interface: tui\n", encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(root))
    monkeypatch.setenv("HERMES_TUI", "1")

    from hermes_cli import kanban_db as kb

    monkeypatch.setattr(kb, "_resolve_hermes_argv", lambda: ["hermes"])

    captured = {}

    class FakeProc:
        pid = 4243

    def fake_popen(cmd, *args, **kwargs):
        captured["cmd"] = list(cmd)
        captured["env"] = dict(kwargs.get("env") or {})
        return FakeProc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    kb._default_spawn(_make_task(kb, assignee="elias"), str(workspace))

    assert "--cli" in captured["cmd"]
    assert "HERMES_TUI" not in captured["env"]


def test_default_spawn_never_inherits_cron_session_marker(monkeypatch, tmp_path):
    """A stale scheduler marker must not classify a later worker as cron."""
    root = tmp_path / ".hermes"
    (root / "profiles" / "elias").mkdir(parents=True)
    root.joinpath("config.yaml").write_text("{}\n", encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(root))
    monkeypatch.setenv("HERMES_CRON_SESSION", "1")

    from hermes_cli import kanban_db as kb

    monkeypatch.setattr(kb, "_resolve_hermes_argv", lambda: ["hermes"])
    captured = {}

    class FakeProc:
        pid = 4244

    def fake_popen(cmd, *args, **kwargs):
        captured["env"] = dict(kwargs.get("env") or {})
        return FakeProc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    kb._default_spawn(_make_task(kb, assignee="elias"), str(workspace))

    assert "HERMES_CRON_SESSION" not in captured["env"]


@pytest.mark.parametrize(
    ("approval_yaml", "expected"),
    [
        ("", "deny"),
        ("approvals:\n  kanban_mode: deny\n", "deny"),
        ("approvals:\n  kanban_mode: trusted_approve\n", "trusted_approve"),
    ],
)
def test_default_spawn_pins_profile_scoped_kanban_approval_mode(
    monkeypatch, tmp_path, approval_yaml, expected
):
    root = tmp_path / ".hermes"
    profile = root / "profiles" / "elias"
    profile.mkdir(parents=True)
    profile.joinpath("config.yaml").write_text(approval_yaml or "{}\n", encoding="utf-8")
    root.joinpath("config.yaml").write_text(
        "approvals:\n  kanban_mode: trusted_approve\n", encoding="utf-8"
    )
    monkeypatch.setenv("HERMES_HOME", str(root))
    monkeypatch.setenv("HERMES_YOLO_MODE", "1")

    from hermes_cli import kanban_db as kb

    monkeypatch.setattr(kb, "_resolve_hermes_argv", lambda: ["hermes"])
    captured = {}

    class FakeProc:
        pid = 4245

    def fake_popen(cmd, *args, **kwargs):
        captured["env"] = dict(kwargs.get("env") or {})
        captured["pass_fds"] = kwargs.get("pass_fds")
        authority_fd = captured["pass_fds"][0]
        captured["claim"] = json.loads(os.read(authority_fd, 4096))
        return FakeProc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    with kb._dispatch_tick_lock(kb.kanban_db_path()) as held:
        assert held is True
        kb._default_spawn(_make_task(kb, assignee="elias"), str(workspace))

    assert captured["env"]["HERMES_KANBAN_WORKER"] == "1"
    assert "HERMES_KANBAN_APPROVAL_MODE" not in captured["env"]
    authority_fd = int(captured["env"]["HERMES_KANBAN_AUTHORITY_FD"])
    origin_fd = int(captured["env"]["HERMES_KANBAN_ORIGIN_FD"])
    assert captured["pass_fds"] == (authority_fd, origin_fd)
    assert captured["claim"] == {
        "version": 2,
        "parent_pid": os.getpid(),
        "task_id": "t_spawn_tools",
        "profile": "elias",
        "hermes_home": str(profile.resolve()),
        "mode": expected,
    }
    with pytest.raises(OSError):
        os.fstat(authority_fd)
    with pytest.raises(OSError):
        os.fstat(origin_fd)
    assert "HERMES_YOLO_MODE" not in captured["env"]


def test_worker_tool_subprocess_does_not_inherit_approval_authority_markers(monkeypatch):
    monkeypatch.setenv("HERMES_KANBAN_WORKER", "1")
    monkeypatch.setenv("HERMES_KANBAN_APPROVAL_MODE", "trusted_approve")
    monkeypatch.setenv("HERMES_KANBAN_AUTHORITY_FD", "42")
    monkeypatch.setenv("HERMES_KANBAN_ORIGIN_FD", "43")

    from tools.environments.local import (
        _make_run_env,
        _sanitize_subprocess_env,
        hermes_subprocess_env,
    )

    children = [
        _make_run_env({}),
        _sanitize_subprocess_env(dict(os.environ)),
        hermes_subprocess_env(inherit_credentials=True),
    ]

    for child_env in children:
        assert "HERMES_KANBAN_WORKER" not in child_env
        assert "HERMES_KANBAN_APPROVAL_MODE" not in child_env
        assert "HERMES_KANBAN_AUTHORITY_FD" not in child_env
        assert "HERMES_KANBAN_ORIGIN_FD" not in child_env


def test_inherited_authority_fd_is_consumed_once_and_parent_bound(tmp_path):
    from hermes_cli import kanban_approval_authority as authority
    from hermes_cli import kanban_db as kb

    profile_home = tmp_path / "profiles" / "elias"
    profile_home.mkdir(parents=True)
    db_path = tmp_path / "kanban.db"
    env = dict(os.environ)
    env.update(
        {
            "HERMES_KANBAN_TASK": "task-1",
            "HERMES_PROFILE": "elias",
            "HERMES_HOME": str(profile_home),
            "HERMES_KANBAN_DB": str(db_path),
        }
    )
    with kb._dispatch_tick_lock(db_path) as held:
        assert held is True
        claim_fd, origin_fd = authority.create_authority_pipe(
            task_id="task-1",
            profile="elias",
            hermes_home=str(profile_home),
            mode="trusted_approve",
            kanban_db=str(db_path),
        )
        env["HERMES_KANBAN_AUTHORITY_FD"] = str(claim_fd)
        env["HERMES_KANBAN_ORIGIN_FD"] = str(origin_fd)
        proc = subprocess.Popen(
            [
                sys.executable,
                "-c",
                (
                    "import json,os; "
                    "from hermes_cli.kanban_approval_authority import "
                    "consume_inherited_authority,get_current_authority; "
                    "first=consume_inherited_authority(); current=get_current_authority(); "
                    "second=consume_inherited_authority(); "
                    "print(json.dumps({'first': first, 'second': second, "
                    "'task': None if current is None else current.task_id, "
                    "'locators': [k for k in os.environ if k in "
                    "('HERMES_KANBAN_AUTHORITY_FD','HERMES_KANBAN_ORIGIN_FD')]}))"
                ),
            ],
            env=env,
            pass_fds=(claim_fd, origin_fd),
            text=True,
            stdout=subprocess.PIPE,
        )
        os.close(claim_fd)
        os.close(origin_fd)
    stdout, _ = proc.communicate(timeout=10)

    assert json.loads(stdout) == {
        "first": True,
        "second": False,
        "task": "task-1",
        "locators": [],
    }


def test_non_dispatcher_parent_cannot_fabricate_trusted_approval_grant(tmp_path):
    """A matching parent PID and self-authored JSON pipe are not authority."""
    profile_home = tmp_path / "profiles" / "elias"
    profile_home.mkdir(parents=True)
    read_fd, write_fd = os.pipe()
    claim = {
        "version": 1,
        "parent_pid": os.getpid(),
        "task_id": "fabricated-task",
        "profile": "elias",
        "hermes_home": str(profile_home.resolve()),
        "mode": "trusted_approve",
    }
    os.write(write_fd, json.dumps(claim).encode("utf-8"))
    os.close(write_fd)
    env = dict(os.environ)
    env.update(
        {
            "HERMES_KANBAN_AUTHORITY_FD": str(read_fd),
            "HERMES_KANBAN_TASK": claim["task_id"],
            "HERMES_PROFILE": claim["profile"],
            "HERMES_HOME": claim["hermes_home"],
        }
    )
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import json; "
                "from hermes_cli.kanban_approval_authority import "
                "consume_inherited_authority,get_current_authority; "
                "consumed=consume_inherited_authority(); "
                "current=get_current_authority(); "
                "print(json.dumps({'consumed': consumed, "
                "'authority': None if current is None else current.mode}))"
            ),
        ],
        env=env,
        pass_fds=(read_fd,),
        check=True,
        text=True,
        capture_output=True,
    )
    os.close(read_fd)

    assert json.loads(probe.stdout) == {"consumed": False, "authority": None}


def test_fresh_fd_is_not_mistaken_for_dispatchers_locked_open_description(tmp_path):
    """The same lock inode is insufficient; the inherited fd must own the lease."""
    from hermes_cli import kanban_approval_authority as authority
    from hermes_cli import kanban_db as kb

    db_path = tmp_path / "kanban.db"
    lock_path = str(db_path) + ".dispatch.lock"
    with kb._dispatch_tick_lock(db_path) as held:
        assert held is True
        fabricated_fd = os.open(lock_path, os.O_RDWR)
        try:
            assert not authority._origin_is_active_dispatcher_lock(
                fabricated_fd, lock_path
            )
        finally:
            os.close(fabricated_fd)

        claim_fd, inherited_origin_fd = authority.create_authority_pipe(
            task_id="task-1",
            profile="elias",
            hermes_home=str(tmp_path),
            mode="trusted_approve",
            kanban_db=str(db_path),
        )
        os.close(claim_fd)
        try:
            assert authority._origin_is_active_dispatcher_lock(
                inherited_origin_fd, lock_path
            )
        finally:
            os.close(inherited_origin_fd)


def test_authority_pipe_rejects_oversized_claim_before_allocation(tmp_path):
    from hermes_cli import kanban_approval_authority as authority

    with pytest.raises(ValueError, match="too large"):
        authority.create_authority_pipe(
            task_id="x" * 5000,
            profile="elias",
            hermes_home=str(tmp_path),
            mode="trusted_approve",
            kanban_db=str(tmp_path / "kanban.db"),
        )


def test_default_spawn_model_override_survives_real_cli_parse(monkeypatch, tmp_path):
    """The dispatcher's pre-``chat`` model flag must reach ``args.model``.

    This is an integration contract between Kanban's worker argv builder and
    the real CLI parser. A parser default once erased the explicit override,
    silently sending the worker to its profile default or fallback instead.
    """
    root = tmp_path / ".hermes"
    (root / "profiles" / "elias").mkdir(parents=True)
    root.joinpath("config.yaml").write_text("{}\n", encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(root))

    from hermes_cli import kanban_db as kb
    from hermes_cli._parser import build_top_level_parser

    monkeypatch.setattr(kb, "_resolve_hermes_argv", lambda: ["hermes"])
    captured = {}

    class FakeProc:
        pid = 4244

    def fake_popen(cmd, *args, **kwargs):
        captured["cmd"] = list(cmd)
        return FakeProc()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    task = _make_task(kb, assignee="elias")
    task.model_override = "gpt-5.6-sol"
    kb._default_spawn(task, str(workspace))

    parser, _subparsers, _chat_parser = build_top_level_parser()
    # Profile selection is attached by the outer CLI bootstrap rather than
    # build_top_level_parser(); remove that already-validated prefix and parse
    # the worker flags/subcommand through the real shared parser.
    assert captured["cmd"][1:3] == ["-p", "elias"]
    args = parser.parse_args(captured["cmd"][3:])

    assert args.command == "chat"
    assert args.model == "gpt-5.6-sol"
    assert args.query == "work kanban task t_spawn_tools"


def test_resolve_worker_cli_toolsets_uses_profile_home_not_parent_config(monkeypatch, tmp_path):
    root = tmp_path / ".hermes"
    profile = root / "profiles" / "elias"
    profile.mkdir(parents=True)
    root.joinpath("config.yaml").write_text("platform_toolsets:\n  cli:\n    - kanban\n", encoding="utf-8")
    profile.joinpath("config.yaml").write_text(
        """
platform_toolsets:
  cli:
    - terminal
    - web
toolsets:
  - hermes-cli
""".lstrip(),
        encoding="utf-8",
    )
    monkeypatch.setenv("HERMES_HOME", str(root))

    from hermes_cli import kanban_db as kb

    resolved = kb._resolve_worker_cli_toolsets(str(profile))

    assert resolved is not None
    assert "terminal" in resolved
    assert "web" in resolved
    assert "kanban" in resolved  # recovered worker lifecycle surface
    assert resolved != ["kanban"]
