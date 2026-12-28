"""Self-terminating background idle-stop watchdog for `kb.instance`."""

from __future__ import annotations

import argparse
import fcntl
import importlib
import json
import os
import select
import signal
import subprocess
import sys
import time
from contextlib import suppress
from pathlib import Path
from typing import IO, TYPE_CHECKING

from kb import repo

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from datetime import timedelta

WATCHDOG_FILE = repo.STATE / "watchdog.lock"
WATCHDOG_MIN_POLL_SECONDS = 5.0
WATCHDOG_MAX_POLL_SECONDS = 60.0
WATCHDOG_MAX_ERRORS = 3


def _watchdog_enabled(root: Path) -> bool:
    from kb import instance  # noqa: PLC0415

    if bool(os.environ.get("KB_BOLT")):
        return False
    flag = os.environ.get("KB_IDLE_WATCHDOG", "").strip().lower()
    if flag in ("0", "false", "off", "no"):
        return False
    ci = os.environ.get("CI", "").strip().lower()
    if ci in ("1", "true", "yes") and flag not in ("1", "true", "on", "yes"):
        return False
    cfg_root = instance._config_root(root)  # noqa: SLF001
    return (
        instance.main_idle_timeout(cfg_root) is not None
        or instance.worktree_idle_timeout(cfg_root) is not None
    )


def watchdog_pid(root: Path = repo.ROOT) -> int | None:
    """PID of the live idle-stop watchdog holding `watchdog.lock`, or None."""
    from kb import instance  # noqa: PLC0415

    path = instance._shared_root(root) / WATCHDOG_FILE  # noqa: SLF001
    if not path.is_file():
        return None
    try:
        with path.open("r", encoding="utf-8") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                raw = json.loads(handle.read().strip() or "{}")
                pid = raw.get("pid") if isinstance(raw, dict) else None
                return pid if type(pid) is int and pid > 0 else -1
            else:
                fcntl.flock(handle, fcntl.LOCK_UN)
                return None
    except (OSError, ValueError):
        return None


def stop_watchdog(root: Path) -> None:
    """Wake the live watchdog so it re-evaluates running containers under lock."""
    pid = watchdog_pid(root)
    if pid is not None and pid > 0 and pid != os.getpid():
        with suppress(OSError):
            os.kill(pid, signal.SIGUSR1)


def _watchdog_python(watch_root: Path) -> str:
    candidate = watch_root / ".venv" / "bin" / "python"
    if (
        candidate.is_file()
        and os.access(candidate, os.X_OK)
        and (watch_root / "tools/kb/src/kb/_instance_watchdog.py").is_file()
    ):
        return str(candidate)
    return sys.executable


def ensure_watchdog(root: Path = repo.ROOT) -> bool:
    """Spawn a detached idle-stop watchdog if enabled and not already running."""
    from kb import instance  # noqa: PLC0415

    if not _watchdog_enabled(root):
        return False
    if watchdog_pid(root) is not None:
        return False
    watch_root = instance._shared_root(root)  # noqa: SLF001
    if not (watch_root / instance.COMPOSE).is_file():
        return False
    env = os.environ.copy()
    env.pop("PYTHONPYCACHEPREFIX", None)
    instance.subprocess.Popen(
        [_watchdog_python(watch_root), "-P", "-m", "kb.instance", "--watch", str(watch_root)],
        cwd=str(watch_root),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        start_new_session=True,
    )
    return True


def _remaining_seconds(
    tree: Path | None,
    name: str,
    idle_limit: timedelta,
) -> float:
    from kb import instance  # noqa: PLC0415

    _, recorded_dt = instance._recorded_last_used(tree)  # noqa: SLF001
    effective = instance._effective_last_used(recorded_dt, instance.started_at(name))  # noqa: SLF001
    if effective is None:
        return 0.0
    return max(0.0, (idle_limit - (instance._now() - effective)).total_seconds())  # noqa: SLF001


def next_idle_delay(root: Path = repo.ROOT) -> float | None:
    """Seconds until the next running instance reaches its idle timeout, or None
    when no running instance has an active idle timeout."""
    from kb import instance  # noqa: PLC0415

    service = instance.compose(root)
    cfg_root = instance._config_root(root)  # noqa: SLF001
    delays: list[float] = []
    main_limit = instance.main_idle_timeout(cfg_root)
    if main_limit is not None and instance.state_of(service.container) == "running":
        delays.append(_remaining_seconds(instance.main_root(root), service.container, main_limit))
    wt_limit = instance.worktree_idle_timeout(cfg_root)
    if wt_limit is not None:
        delays.extend(
            _remaining_seconds(Path(item.worktree), item.name, wt_limit)
            for item in instance.containers(root)
            if item.running
        )
    return min(delays) if delays else None


def _format_timeout(limit: timedelta | None) -> str:
    if limit is None:
        return "disabled"
    seconds = int(limit.total_seconds())
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0:
        return f"{seconds // 60}m"
    return f"{seconds}s"


def status_line(root: Path = repo.ROOT) -> str:
    """Format the idle auto-stop and watchdog status line for `kb instance status`."""
    from kb import instance  # noqa: PLC0415

    cfg_root = instance._config_root(root)  # noqa: SLF001
    pid = watchdog_pid(root)
    watchdog_text = (
        f"active (pid {pid})"
        if pid is not None and pid > 0
        else ("active" if pid is not None else "inactive")
    )
    return (
        f"idle auto-stop: main {_format_timeout(instance.main_idle_timeout(cfg_root))}, "
        f"worktree {_format_timeout(instance.worktree_idle_timeout(cfg_root))}; "
        f"watchdog {watchdog_text}"
    )


def _noop_log(*_args: object) -> None:
    return None


def _release_watchdog_lock(handle: IO[str]) -> None:
    handle.seek(0)
    handle.truncate()
    handle.flush()
    fcntl.flock(handle, fcntl.LOCK_UN)


def watch(
    root: Path = repo.ROOT,
    *,
    sleep: Callable[[float], None] = time.sleep,
    stop_requested: Callable[[], bool] | None = None,
    max_cycles: int | None = None,
) -> int:
    """Monitor repo Memgraph instances and stop idle containers until none run."""
    from kb import instance  # noqa: PLC0415

    importlib.import_module("kb.publication")
    lock_path = instance._shared_root(root) / WATCHDOG_FILE  # noqa: SLF001
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        handle.seek(0)
        handle.truncate()
        handle.write(
            json.dumps(
                {
                    "pid": os.getpid(),
                    "started_at": instance._format_timestamp(instance._now()),  # noqa: SLF001
                }
            )
            + "\n"
        )
        handle.flush()
        released = False
        errors = 0
        cycles = 0
        try:
            while True:
                if (stop_requested is not None and stop_requested()) or not root.is_dir():
                    break
                try:
                    with instance._instance_lock(root):  # noqa: SLF001
                        instance._prune_locked(root, log=_noop_log)  # noqa: SLF001
                        delay = instance.next_idle_delay(root)
                        if delay is None:
                            _release_watchdog_lock(handle)
                            released = True
                            break
                    errors = 0
                except (repo.KbError, OSError):
                    errors += 1
                    if errors >= WATCHDOG_MAX_ERRORS:
                        break
                    delay = WATCHDOG_MAX_POLL_SECONDS
                cycles += 1
                if max_cycles is not None and cycles >= max_cycles:
                    break
                sleep(min(max(delay, WATCHDOG_MIN_POLL_SECONDS), WATCHDOG_MAX_POLL_SECONDS))
        finally:
            if not released:
                _release_watchdog_lock(handle)
    return 0


def watch_cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m kb.instance")
    parser.add_argument("--watch", required=True, type=Path, help="working tree root to monitor")
    args = parser.parse_args(argv)

    read_fd, write_fd = os.pipe()
    os.set_blocking(read_fd, False)
    os.set_blocking(write_fd, False)
    stopping = False

    def _wake_pipe() -> None:
        with suppress(OSError):
            os.write(write_fd, b"x")

    def _request_stop(_signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True
        _wake_pipe()

    def _request_wake(_signum: int, _frame: object) -> None:
        _wake_pipe()

    def _drain_pipe() -> None:
        while True:
            try:
                if not os.read(read_fd, 64):
                    break
            except OSError:
                break

    def _sleep(seconds: float) -> None:
        if not stopping:
            with suppress(OSError):
                select.select([read_fd], [], [], seconds)
            _drain_pipe()

    prev_term = signal.signal(signal.SIGTERM, _request_stop)
    prev_int = signal.signal(signal.SIGINT, _request_stop)
    prev_usr1 = signal.signal(signal.SIGUSR1, _request_wake)
    try:
        return watch(args.watch, sleep=_sleep, stop_requested=lambda: stopping)
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGUSR1, prev_usr1)
        os.close(read_fd)
        os.close(write_fd)
