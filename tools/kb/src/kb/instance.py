"""Graph instances by working tree (tools/kb/SPEC.md, section 11).

The main working tree uses the `memgraph` compose service of tools/memgraph/ on
its published port (with `lab` opt-in behind `--profile lab`). A linked working
tree gets a container from the image of the compose file, with its data under
`.kb/memgraph/` and a loopback port from `[instances]` in tools/kb/config.toml.
Both main and linked working trees record container, port, image, and last-used
time in `.kb/instance.toml`, auto-start on demand when Bolt is accessed while
stopped, and stop cleanly after their configured idle timeouts via a
self-terminating background watchdog (`--storage-snapshot-on-exit=true`).
`KB_BOLT` overrides the connection for tests against a scratch server.
"""

from __future__ import annotations

import fcntl
import hashlib
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import tomllib
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

from kb import _instance_watchdog, lock, repo
from kb._instance_watchdog import (  # noqa: F401
    WATCHDOG_FILE,
    WATCHDOG_MAX_ERRORS,
    WATCHDOG_MAX_POLL_SECONDS,
    WATCHDOG_MIN_POLL_SECONDS,
    ensure_watchdog,
    next_idle_delay,
    watch,
    watchdog_pid,
)
from kb._instance_watchdog import stop_watchdog as _stop_watchdog

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Mapping

COMPOSE = Path("tools/memgraph/docker-compose.yml")
FILE = repo.STATE / "instance.toml"
LOCK_FILE = repo.STATE / "instance.lock"
BACKUP_LOCK = Path("tools/memgraph/backup.lock")
DATA = repo.STATE / "memgraph"
REPO_LABEL = "vq.kb.repo"
TREE_LABEL = "vq.kb.worktree"
PORT_LABEL = "vq.kb.port"
LAB_PROFILE = "lab"
BOLT_PORT = 7687
READY_SECONDS = 90
STOP_TIMEOUT_SECONDS = 120
LAB_STOP_TIMEOUT_SECONDS = 30
DEFAULT_MAIN_IDLE_MINUTES = 45
DEFAULT_WORKTREE_IDLE_HOURS = 4


@dataclass(frozen=True)
class Compose:
    image: str
    container: str
    port: int
    flags: tuple[str, ...]
    restart: str | None = None
    lab_container: str | None = None
    lab_profiles: tuple[str, ...] = ()
    lab_restart: str | None = None


@dataclass(frozen=True)
class Container:
    name: str
    state: str
    worktree: str
    port: int | None

    @property
    def running(self) -> bool:
        return self.state == "running"


@dataclass(frozen=True)
class _IdleTarget:
    tree: Path | None
    name: str
    idle_limit: timedelta
    extra_containers: tuple[str, ...] = ()
    check_backup: bool = False


def _parse_restart(body: str) -> str | None:
    match = re.search(r'^\s+restart:\s*["\']?([^\s#"\']+)["\']?', body, re.MULTILINE)
    return str(match.group(1)) if match is not None else None


def _parse_profiles(body: str) -> tuple[str, ...]:
    inline = re.search(r"^\s+profiles:\s*\[([^\]]*)\]", body, re.MULTILINE)
    if inline is not None:
        raw_items = str(inline.group(1)).split(",")
        return tuple(cleaned for item in raw_items if (cleaned := item.strip().strip("\"'")))
    block = re.search(r"^\s+profiles:\s*(?:#.*)?\n((?:\s+-\s+.*\n?)+)", body, re.MULTILINE)
    if block is None:
        return ()
    found: list[str] = []
    for line in str(block.group(1)).splitlines():
        item = re.match(r'^\s+-\s+["\']?([^\s#"\']+)["\']?', line)
        if item is not None:
            found.append(str(item.group(1)))
    return tuple(found)


def compose(root: Path = repo.ROOT) -> Compose:
    """The image, container name, published Bolt port, server flags, restart
    policy, and optional Lab profile settings of the compose file."""
    text = (root / COMPOSE).read_text(encoding="utf-8")
    block = re.search(r"^  memgraph:\n(.*?)(?=^  \S|\Z)", text, re.MULTILINE | re.DOTALL)
    if block is None:
        raise repo.KbError(f"{COMPOSE}: no memgraph service")
    body = str(block.group(1))
    image_match = re.search(r"^\s+image:\s*(\S+)", body, re.MULTILINE)
    container_match = re.search(r"^\s+container_name:\s*(\S+)", body, re.MULTILINE)
    port_match = re.search(rf'^\s*- "127\.0\.0\.1:(\d+):{BOLT_PORT}"', body, re.MULTILINE)
    command_match = re.search(r"^\s+command:\n((?:\s+- .*\n)+)", body, re.MULTILINE)
    fields = {
        "image": image_match,
        "container": container_match,
        "port": port_match,
        "command": command_match,
    }
    if (
        image_match is None
        or container_match is None
        or port_match is None
        or command_match is None
    ):
        absent = [name for name, match in fields.items() if match is None]
        raise repo.KbError(f"{COMPOSE}: the memgraph service lacks {', '.join(absent)}")

    lab_block = re.search(r"^  lab:\n(.*?)(?=^  \S|\Z)", text, re.MULTILINE | re.DOTALL)
    lab_container: str | None = None
    lab_profiles: tuple[str, ...] = ()
    lab_restart: str | None = None
    if lab_block is not None:
        lab_body = str(lab_block.group(1))
        lab_name = re.search(r"^\s+container_name:\s*(\S+)", lab_body, re.MULTILINE)
        lab_container = str(lab_name.group(1)) if lab_name is not None else None
        lab_profiles = _parse_profiles(lab_body)
        lab_restart = _parse_restart(lab_body)

    return Compose(
        str(image_match.group(1)),
        str(container_match.group(1)),
        int(port_match.group(1)),
        tuple(re.findall(r'- "(--[^"]+)"', str(command_match.group(1)))),
        restart=_parse_restart(body),
        lab_container=lab_container,
        lab_profiles=lab_profiles,
        lab_restart=lab_restart,
    )


def _git_path(root: Path, option: str) -> Path:
    git_bin = shutil.which("git") or "git"
    result = subprocess.run(  # noqa: S603
        [git_bin, "rev-parse", "--path-format=absolute", option],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise repo.KbError(f"git rev-parse {option}: {result.stderr.strip()}")
    return Path(result.stdout.strip()).resolve()


def common_dir(root: Path = repo.ROOT) -> Path:
    return _git_path(root, "--git-common-dir")


def is_main(root: Path = repo.ROOT) -> bool:
    """True in the main working tree, whose git directory is the common one."""
    return _git_path(root, "--git-dir") == common_dir(root)


def main_root(root: Path = repo.ROOT) -> Path | None:
    """The main working tree of this repository, or None for a bare repository."""
    if is_main(root):
        return Path(root).resolve()
    common = common_dir(root)
    if common.name == ".git":
        candidate = common.parent
        if candidate.is_dir():
            return candidate
    return None


def _shared_root(root: Path = repo.ROOT) -> Path:
    try:
        found = main_root(root)
    except repo.KbError:
        return Path(root).resolve()
    return found.resolve() if found is not None else Path(root).resolve()


def _config_root(root: Path = repo.ROOT) -> Path:
    shared = _shared_root(root)
    if (shared / repo.CONFIG).is_file():
        return shared
    return Path(root)


def worktrees(root: Path = repo.ROOT) -> set[str]:
    git_bin = shutil.which("git") or "git"
    result = subprocess.run(  # noqa: S603
        [git_bin, "worktree", "list", "--porcelain"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    )
    return {
        str(Path(line.removeprefix("worktree ")).resolve())
        for line in result.stdout.splitlines()
        if line.startswith("worktree ")
    }


def settings(root: Path = repo.ROOT) -> dict[str, object]:
    raw = repo.config(root).get("instances")
    return {str(key): value for key, value in raw.items()} if isinstance(raw, dict) else {}


def _parse_nonnegative_number(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise repo.KbError(f"[instances] {name} must be a non-negative number", code=6)
    number = float(value)
    if number < 0:
        raise repo.KbError(f"[instances] {name} must be a non-negative number", code=6)
    return number


def main_idle_timeout(root: Path = repo.ROOT) -> timedelta | None:
    """Idle duration after which the main container stops, or None if disabled."""
    cfg = settings(root)
    if "main_idle_minutes" in cfg:
        minutes = _parse_nonnegative_number("main_idle_minutes", cfg["main_idle_minutes"])
        return timedelta(minutes=minutes) if minutes > 0 else None
    if "idle_days" in cfg:
        return None
    return timedelta(minutes=DEFAULT_MAIN_IDLE_MINUTES)


def worktree_idle_timeout(root: Path = repo.ROOT) -> timedelta | None:
    """Idle duration after which a linked worktree container stops, or None if disabled."""
    cfg = settings(root)
    if "worktree_idle_hours" in cfg:
        hours = _parse_nonnegative_number("worktree_idle_hours", cfg["worktree_idle_hours"])
        return timedelta(hours=hours) if hours > 0 else None
    if "idle_days" in cfg:
        days = _parse_nonnegative_number("idle_days", cfg["idle_days"])
        return timedelta(days=days) if days > 0 else None
    return timedelta(hours=DEFAULT_WORKTREE_IDLE_HOURS)


def container_name(root: Path = repo.ROOT) -> str:
    return "kb-" + hashlib.sha256(str(Path(root).resolve()).encode()).hexdigest()[:12]


def read(root: Path = repo.ROOT) -> dict[str, object] | None:
    try:
        loaded = tomllib.loads((root / FILE).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    return {str(key): value for key, value in loaded.items()}


def _now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def _format_timestamp(moment: datetime) -> str:
    return moment.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_timestamp(raw: object) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        parsed = datetime.fromisoformat(raw.strip())
    except ValueError:
        return None
    if parsed.year <= 1:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _effective_last_used(
    recorded: datetime | None,
    started: datetime | None,
) -> datetime | None:
    if recorded is None:
        return started
    if started is None:
        return recorded
    return max(recorded, started)


def write(root: Path, container: str, port: int, image: str) -> None:
    path = root / FILE
    with repo.cache_output(path) as output:
        output.write(
            f'container = "{container}"\nport = {port}\nimage = "{image}"\n'
            f'last_used = "{_format_timestamp(_now())}"\n'
        )


def touch(root: Path = repo.ROOT, state: Mapping[str, object] | None = None) -> None:
    """Update `last_used` in `.kb/instance.toml` (throttled to once per minute)."""
    current = state if state is not None else read(root)
    if current is None:
        if (root / COMPOSE).is_file():
            try:
                main_tree = is_main(root)
            except repo.KbError:
                return
            if main_tree:
                service = compose(root)
                write(root, service.container, service.port, service.image)
        return
    seen = _parse_timestamp(current.get("last_used"))
    if seen is not None and 0 <= (_now() - seen).total_seconds() < 60:
        return
    port_val = current["port"]
    port = port_val if isinstance(port_val, int) else int(str(port_val))
    write(root, str(current["container"]), port, str(current["image"]))


def record_activity(root: Path = repo.ROOT) -> None:
    """Record instance activity and ensure the idle-stop watchdog is active."""
    if bool(os.environ.get("KB_BOLT")):
        return
    touch(root)
    ensure_watchdog(root)


def uri(root: Path = repo.ROOT) -> str:
    """The Bolt address of the working tree's instance (read-only)."""
    override = os.environ.get("KB_BOLT")
    if override is not None and override:
        return override
    if is_main(root):
        return f"bolt://localhost:{compose(root).port}"
    state = read(root)
    if state is None:
        raise repo.KbError(
            "this linked working tree has no graph instance; run `uv run kb instance up`", code=6
        )
    return f"bolt://localhost:{state['port']}"


# Docker ----------------------------------------------------------------------


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    docker_bin = shutil.which("docker") or "docker"
    try:
        result = subprocess.run(  # noqa: S603
            [docker_bin, *args], capture_output=True, text=True, check=False
        )
    except FileNotFoundError:
        raise repo.KbError("docker is not installed", code=6) from None
    if check and result.returncode != 0:
        raise repo.KbError(f"docker {' '.join(args[:2])}: {result.stderr.strip()}", code=6)
    return result


def containers(root: Path = repo.ROOT) -> list[Container]:
    """The containers of the linked working trees of this repository."""
    fmt = "\t".join(
        (
            "{{.Names}}",
            "{{.State}}",
            f'{{{{.Label "{TREE_LABEL}"}}}}',
            f'{{{{.Label "{PORT_LABEL}"}}}}',
        )
    )
    result = _docker(
        "ps", "-a", "--filter", f"label={REPO_LABEL}={common_dir(root)}", "--format", fmt
    )
    found: list[Container] = []
    for line in result.stdout.splitlines():
        name, state, tree, port = line.split("\t")
        found.append(Container(name, state, tree, int(port) if port else None))
    return sorted(found, key=lambda item: item.name)


def state_of(name: str) -> str | None:
    result = _docker("inspect", "--format", "{{.State.Status}}", name, check=False)
    return result.stdout.strip() if result.returncode == 0 else None


def started_at(name: str) -> datetime | None:
    """The UTC start timestamp of a Docker container, or None if unavailable."""
    result = _docker("inspect", "--format", "{{.State.StartedAt}}", name, check=False)
    if result.returncode != 0:
        return None
    return _parse_timestamp(result.stdout)


def running_count(root: Path = repo.ROOT) -> int:
    main = state_of(compose(root).container) == "running"
    return int(main) + sum(item.running for item in containers(root))


def _free_port(root: Path) -> int:
    ports = settings(root).get("ports")
    if not isinstance(ports, list) or len(ports) != 2:
        raise repo.KbError("[instances] ports must be [start, end]", code=6)
    start, end = int(str(ports[0])), int(str(ports[1]))
    taken = {item.port for item in containers(root)}
    for port in range(start, end):
        if port in taken:
            continue
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port
    raise repo.KbError(f"no free port in {start}..{end - 1} of [instances] ports", code=6)


def wait_ready(address: str, seconds: float = READY_SECONDS) -> None:
    from neo4j import GraphDatabase  # noqa: PLC0415
    from neo4j.exceptions import ServiceUnavailable  # noqa: PLC0415

    deadline = time.monotonic() + seconds
    while True:
        try:
            with GraphDatabase.driver(address, auth=("", "")) as driver:
                driver.verify_connectivity()
        except (ServiceUnavailable, OSError):
            if time.monotonic() >= deadline:
                raise repo.KbError(
                    f"no graph answers at {address} after {seconds} s", code=6
                ) from None
            time.sleep(1)
        else:
            return


@contextmanager
def _instance_lock(root: Path = repo.ROOT) -> Generator[None, None, None]:
    """Serialize container lifecycle operations across trees of the same repo."""
    lock_path = _shared_root(root) / LOCK_FILE
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


@contextmanager
def _hold_backup_guard(main: Path) -> Generator[bool, None, None]:
    """Hold a non-blocking shared lock on `backup.lock` while stopping main."""
    lock_path = main / BACKUP_LOCK
    if not lock_path.parent.is_dir():
        yield True
        return
    try:
        handle = lock_path.open("a+", encoding="utf-8")
    except OSError:
        yield True
        return
    with handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _recorded_last_used(tree: Path | None) -> tuple[str | None, datetime | None]:
    if tree is None:
        return None, None
    record = read(tree)
    raw = record.get("last_used") if record is not None else None
    label = raw if isinstance(raw, str) else None
    return label, _parse_timestamp(raw)


def _stop_verified(target: _IdleTarget, log: Callable[..., object]) -> bool:
    current_raw, current_dt = _recorded_last_used(target.tree)
    current_effective = _effective_last_used(current_dt, started_at(target.name))
    if current_effective is not None and _now() - current_effective <= target.idle_limit:
        return False
    if state_of(target.name) != "running":
        return False
    _docker("stop", "-t", str(STOP_TIMEOUT_SECONDS), target.name)
    for extra in target.extra_containers:
        if state_of(extra) == "running":
            _docker("stop", "-t", str(LAB_STOP_TIMEOUT_SECONDS), extra)
    since = (
        current_raw
        if current_raw is not None
        else (_format_timestamp(current_effective) if current_effective is not None else "unknown")
    )
    log(f"stopped {target.name}: idle since {since}")
    return True


def _stop_if_idle(target: _IdleTarget, log: Callable[..., object] = print) -> bool:
    """Stop `target.name` cleanly when idle beyond `target.idle_limit` and unlocked."""
    _, recorded_dt = _recorded_last_used(target.tree)
    effective = _effective_last_used(recorded_dt, started_at(target.name))
    if effective is not None and _now() - effective <= target.idle_limit:
        return False
    with ExitStack() as stack:
        if (
            target.tree is not None
            and target.tree.is_dir()
            and not stack.enter_context(lock.try_exclusive(target.tree))
        ):
            return False
        if (
            target.check_backup
            and target.tree is not None
            and not stack.enter_context(_hold_backup_guard(target.tree))
        ):
            return False
        return _stop_verified(target, log)


def _prune_locked(
    root: Path = repo.ROOT,
    log: Callable[..., object] = print,
    *,
    exclude: str | None = None,
) -> list[str]:
    """Remove containers of deleted worktrees and stop idle main and linked
    worktree containers cleanly."""
    stopped: list[str] = []
    service = compose(root)
    main_tree = main_root(root)
    cfg_root = _config_root(root)
    main_limit = main_idle_timeout(cfg_root)
    if (
        main_limit is not None
        and service.container != exclude
        and state_of(service.container) == "running"
    ):
        extras = (service.lab_container,) if service.lab_container is not None else ()
        main_target = _IdleTarget(
            tree=main_tree,
            name=service.container,
            idle_limit=main_limit,
            extra_containers=extras,
            check_backup=True,
        )
        if _stop_if_idle(main_target, log=log):
            stopped.append(service.container)

    alive = worktrees(root)
    wt_limit = worktree_idle_timeout(cfg_root)
    for item in containers(root):
        if str(Path(item.worktree).resolve()) not in alive:
            _docker("rm", "-f", item.name)
            log(f"removed {item.name}: working tree {item.worktree} no longer exists")
            stopped.append(item.name)
            continue
        if not item.running or wt_limit is None or item.name == exclude:
            continue
        if _stop_if_idle(_IdleTarget(Path(item.worktree), item.name, wt_limit), log=log):
            stopped.append(item.name)
    return stopped


def prune(root: Path = repo.ROOT, log: Callable[..., object] = print) -> list[str]:
    """Remove the containers of working trees that no longer exist and stop
    idle main and linked worktree containers per `[instances]` in config."""
    with _instance_lock(root):
        return _prune_locked(root, log)


def _max_running(root: Path) -> int:
    raw_limit = settings(root)["max_running"]
    return raw_limit if isinstance(raw_limit, int) else int(str(raw_limit))


def _check_running_limit(root: Path) -> None:
    limit = _max_running(root)
    if running_count(root) >= limit:
        raise repo.KbError(
            f"{limit} instances run, the limit of [instances] max_running; stop one "
            f"with `uv run kb instance down` in its working tree",
            code=6,
        )


def _wait_ready_and_watch(root: Path, address: str) -> None:
    try:
        wait_ready(address)
    except BaseException:
        with suppress(OSError, repo.KbError):
            ensure_watchdog(root)
        raise
    ensure_watchdog(root)


def _launch_linked_container(
    root: Path,
    name: str,
    state: str | None,
    record: Mapping[str, object] | None,
    service: Compose,
) -> int:
    _check_running_limit(root)
    if state is not None and record is not None:
        _docker("start", name)
        port_val = record["port"]
        return port_val if isinstance(port_val, int) else int(str(port_val))
    if state is not None:
        _docker("rm", "-f", name)
    port = _free_port(root)
    data = root / DATA
    for part in ("lib", "log"):
        (data / part).mkdir(parents=True, exist_ok=True)
    lib_stat = (data / "lib").stat()
    user = f"{lib_stat.st_uid}:{lib_stat.st_gid}" if sys.platform == "linux" else "root"
    _docker(
        "run",
        "-d",
        "--name",
        name,
        "--user",
        user,
        "--label",
        f"{REPO_LABEL}={common_dir(root)}",
        "--label",
        f"{TREE_LABEL}={Path(root).resolve()}",
        "--label",
        f"{PORT_LABEL}={port}",
        "-p",
        f"127.0.0.1:{port}:{BOLT_PORT}",
        "-v",
        f"{data / 'lib'}:/var/lib/memgraph",
        "-v",
        f"{data / 'log'}:/var/log/memgraph",
        service.image,
        *service.flags,
    )
    return port


def _up_locked(
    root: Path,
    log: Callable[..., object],
    *,
    quiet_if_running: bool = False,
) -> str:
    service = compose(root)
    if is_main(root):
        was_running = state_of(service.container) == "running"
        if not quiet_if_running or (not was_running and running_count(root) >= _max_running(root)):
            _prune_locked(root, log, exclude=service.container)
        if not was_running:
            _check_running_limit(root)
            _docker("compose", "-f", str(root / COMPOSE), "up", "-d")
            write(root, service.container, service.port, service.image)
        else:
            record = read(root)
            if record is None or record.get("image") != service.image:
                write(root, service.container, service.port, service.image)
            else:
                touch(root, record)
        address = f"bolt://localhost:{service.port}"
        _wait_ready_and_watch(root, address)
        if not (quiet_if_running and was_running):
            log(f"main instance {service.container} at {address}")
        return address

    name = container_name(root)
    state = state_of(name)
    record = read(root)
    was_running = state == "running" and record is not None
    if not quiet_if_running or (not was_running and running_count(root) >= _max_running(root)):
        _prune_locked(root, log, exclude=name)
    if state == "running" and record is not None:
        touch(root, record)
    else:
        port = _launch_linked_container(root, name, state, record, service)
        write(root, name, port, service.image)
    address = uri(root)
    _wait_ready_and_watch(root, address)
    if not (quiet_if_running and was_running):
        log(f"instance {name} at {address}")
    return address


def up(root: Path = repo.ROOT, log: Callable[..., object] = print) -> str:
    with _instance_lock(root):
        return _up_locked(root, log)


def ensure_running(root: Path = repo.ROOT, log: Callable[..., object] = print) -> str:
    """Ensure the working tree's Memgraph instance is running and ready.

    Returns the Bolt URI. When `KB_BOLT` is set, returns that override without
    starting or modifying any Docker container.
    """
    override = os.environ.get("KB_BOLT")
    if override is not None and override:
        return override
    with _instance_lock(root):
        return _up_locked(root, log, quiet_if_running=True)


def down(root: Path = repo.ROOT, log: Callable[..., object] = print) -> None:
    with _instance_lock(root):
        if is_main(root):
            service = compose(root)
            compose_args = ["compose", "-f", str(root / COMPOSE)]
            if LAB_PROFILE in service.lab_profiles:
                compose_args.extend(["--profile", LAB_PROFILE])
            compose_args.extend(["down", "-t", str(STOP_TIMEOUT_SECONDS)])
            _docker(*compose_args)
            (root / FILE).unlink(missing_ok=True)
            log(f"stopped the main instance {service.container}")
        else:
            name = container_name(root)
            state = state_of(name)
            if state == "running":
                _docker("stop", "-t", str(STOP_TIMEOUT_SECONDS), name)
            if state is not None:
                _docker("rm", "-f", name)
                log(f"removed {name}; the graph data stays in {DATA}")
            (root / FILE).unlink(missing_ok=True)
        if running_count(root) == 0:
            _stop_watchdog(root)


def status(root: Path = repo.ROOT) -> list[str]:
    service = compose(root)
    main_tree = main_root(root)
    main_record = read(main_tree) if main_tree is not None else None
    main_last = (
        f", last used {main_record['last_used']}"
        if main_record is not None and "last_used" in main_record
        else ""
    )
    main_state = state_of(service.container) or "absent"
    lines: list[str] = []
    if is_main(root):
        lines.append(
            f"working tree: main; instance {service.container} "
            f"{main_state} at {uri(root)}{main_last}"
        )
    else:
        record = read(root)
        name = container_name(root)
        where = (
            f"port {record['port']}, last used {record['last_used']}"
            if record is not None
            else "no record"
        )
        lines.append(f"working tree: linked; instance {name} {state_of(name) or 'absent'}, {where}")
    lines.append(f"main instance {service.container}: {main_state}{main_last}")
    if service.lab_container is not None:
        lab_state = state_of(service.lab_container) or "absent"
        profile = f" (profile: {', '.join(service.lab_profiles)})" if service.lab_profiles else ""
        lines.append(f"lab instance {service.lab_container}: {lab_state}{profile}")
    lines.extend(
        f"{item.name}: {item.state}, port {item.port}, working tree {item.worktree}"
        for item in containers(root)
    )
    lines.append(_instance_watchdog.status_line(root))
    lines.append(
        f"running: {running_count(root)} of [instances] max_running {settings(root)['max_running']}"
    )
    return lines


if __name__ == "__main__":
    sys.exit(_instance_watchdog.watch_cli())
