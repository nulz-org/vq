from __future__ import annotations

import fcntl
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from unittest import mock

import yaml
from neo4j.exceptions import ServiceUnavailable

from kb import _instance_watchdog, graph, instance, lock, repo


def _completed(
    stdout: str = "", returncode: int = 0, stderr: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(["docker"], returncode, stdout, stderr)


def _write_config(
    root: Path,
    *,
    main_idle_minutes: object | None = 45,
    worktree_idle_hours: object | None = 4,
    idle_days: object | None = None,
    max_running: int = 3,
) -> None:
    lines = ["[instances]", f"max_running = {max_running}", "ports = [17687, 17787]"]
    if main_idle_minutes is not None:
        lines.append(f"main_idle_minutes = {main_idle_minutes}")
    if worktree_idle_hours is not None:
        lines.append(f"worktree_idle_hours = {worktree_idle_hours}")
    if idle_days is not None:
        lines.append(f"idle_days = {idle_days}")
    path = root / repo.CONFIG
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_compose(root: Path, text: str | None = None) -> None:
    path = root / instance.COMPOSE
    path.parent.mkdir(parents=True, exist_ok=True)
    if text is None:
        text = (repo.ROOT / instance.COMPOSE).read_text(encoding="utf-8")
    path.write_text(text, encoding="utf-8")


class InstanceTest(unittest.TestCase):
    def test_the_compose_file_gives_the_image_port_flags_and_opt_in_lab_profile(self):
        service = instance.compose()
        self.assertTrue(service.image.startswith("memgraph/memgraph-mage:"))
        self.assertEqual(service.container, "vq-memgraph-mage")
        self.assertIn("--data-recovery-on-startup=true", service.flags)
        self.assertIn("--storage-snapshot-on-exit=true", service.flags)
        self.assertIn("--storage-snapshot-retention-count=1", service.flags)
        self.assertIsInstance(service.port, int)
        self.assertEqual(service.restart, "no")
        self.assertEqual(service.lab_container, "vq-memgraph-lab")
        self.assertEqual(service.lab_profiles, ("lab",))
        self.assertEqual(service.lab_restart, "no")

        parsed = yaml.safe_load((repo.ROOT / instance.COMPOSE).read_text(encoding="utf-8"))
        self.assertEqual(parsed["services"]["memgraph"]["restart"], "no")
        self.assertEqual(parsed["services"]["lab"]["restart"], "no")
        self.assertEqual(parsed["services"]["lab"]["profiles"], ["lab"])

    def test_inline_compose_profiles_are_parsed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            text = (
                (repo.ROOT / instance.COMPOSE)
                .read_text(encoding="utf-8")
                .replace(
                    "    profiles:\n      - lab",
                    "    profiles: [lab, debug]",
                )
            )
            _write_compose(root, text)
            service = instance.compose(root)
            self.assertEqual(service.lab_profiles, ("lab", "debug"))

    def test_a_linked_tree_takes_a_container_name_from_its_path(self):
        self.assertEqual(
            instance.container_name(Path("/a/b")), instance.container_name(Path("/a/b"))
        )
        self.assertNotEqual(
            instance.container_name(Path("/a/b")), instance.container_name(Path("/a/c"))
        )
        self.assertRegex(instance.container_name(Path("/a/b")), r"^kb-[0-9a-f]{12}$")

    def test_the_port_range_and_idle_timeouts_match_config_contract(self):
        settings = cast("dict[str, Any]", instance.settings())
        start, end = settings["ports"]
        self.assertLess(start, end)
        self.assertFalse(start <= instance.compose().port < end)
        self.assertGreaterEqual(settings["max_running"], 1)

        main_idle = instance.main_idle_timeout()
        worktree_idle = instance.worktree_idle_timeout()
        assert main_idle is not None and worktree_idle is not None
        self.assertGreaterEqual(main_idle, timedelta(minutes=30))
        self.assertLessEqual(main_idle, timedelta(minutes=60))
        self.assertGreater(worktree_idle, timedelta(0))
        self.assertLess(worktree_idle, timedelta(days=1))

    def test_idle_timeouts_support_disable_legacy_fallback_and_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_config(root, main_idle_minutes=0, worktree_idle_hours=0)
            self.assertIsNone(instance.main_idle_timeout(root))
            self.assertIsNone(instance.worktree_idle_timeout(root))

            _write_config(root, main_idle_minutes=30, worktree_idle_hours=None, idle_days=2)
            self.assertEqual(instance.main_idle_timeout(root), timedelta(minutes=30))
            self.assertEqual(instance.worktree_idle_timeout(root), timedelta(days=2))

            _write_config(root, main_idle_minutes=None, worktree_idle_hours=None, idle_days=7)
            self.assertIsNone(instance.main_idle_timeout(root))
            self.assertEqual(instance.worktree_idle_timeout(root), timedelta(days=7))

            _write_config(root, main_idle_minutes=-5, worktree_idle_hours=2)
            with self.assertRaises(repo.KbError) as caught:
                instance.main_idle_timeout(root)
            self.assertEqual(caught.exception.code, 6)

            _write_config(root, main_idle_minutes="true", worktree_idle_hours=2)
            with self.assertRaises(repo.KbError) as caught:
                instance.main_idle_timeout(root)
            self.assertEqual(caught.exception.code, 6)

    def test_the_main_tree_uses_the_published_port(self):
        if not instance.is_main(repo.ROOT):
            self.skipTest("a linked working tree")
        with mock.patch.dict(os.environ):
            os.environ.pop("KB_BOLT", None)
            self.assertEqual(instance.uri(), f"bolt://localhost:{instance.compose().port}")


class TimestampAndActivityTest(unittest.TestCase):
    def test_touch_creates_main_record_and_throttles_updates_to_60_seconds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_compose(root)
            t0 = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)
            with (
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "_now", return_value=t0),
            ):
                instance.touch(root)
                first = instance.read(root)
                assert first is not None
                self.assertEqual(first["container"], "vq-memgraph-mage")
                self.assertEqual(first["port"], 7687)
                self.assertEqual(first["last_used"], "2026-12-28T12:00:00Z")

            with (
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "_now", return_value=t0 + timedelta(seconds=30)),
            ):
                instance.touch(root)
                within = instance.read(root)
                assert within is not None
                self.assertEqual(within["last_used"], "2026-12-28T12:00:00Z")

            with (
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "_now", return_value=t0 + timedelta(seconds=61)),
            ):
                instance.touch(root)
                later = instance.read(root)
                assert later is not None
                self.assertEqual(later["last_used"], "2026-12-28T12:01:01Z")

    def test_uri_is_read_only_and_does_not_rewrite_last_used(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            t0 = datetime(2026, 12, 28, 10, 0, 0, tzinfo=UTC)
            with mock.patch.object(instance, "_now", return_value=t0):
                instance.write(root, "kb-deadbeef0000", 17687, "memgraph/memgraph-mage:3.11.0")
            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(instance, "is_main", return_value=False),
                mock.patch.object(instance, "_now", return_value=t0 + timedelta(hours=5)),
            ):
                os.environ.pop("KB_BOLT", None)
                self.assertEqual(instance.uri(root), "bolt://localhost:17687")
            record = instance.read(root)
            assert record is not None
            self.assertEqual(record["last_used"], "2026-12-28T10:00:00Z")

    def test_record_activity_touches_and_starts_watchdog_unless_kb_bolt_is_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_compose(root)
            _write_config(root)
            with (
                mock.patch.dict(os.environ, {"KB_BOLT": "bolt://127.0.0.1:19999"}),
                mock.patch.object(instance, "touch") as touch,
                mock.patch.object(instance, "ensure_watchdog") as watchdog,
            ):
                instance.record_activity(root)
                touch.assert_not_called()
                watchdog.assert_not_called()

            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(instance, "touch") as touch,
                mock.patch.object(instance, "ensure_watchdog") as watchdog,
            ):
                os.environ.pop("KB_BOLT", None)
                instance.record_activity(root)
                touch.assert_called_once_with(root)
                watchdog.assert_called_once_with(root)


class OnDemandAutoStartTest(unittest.TestCase):
    def test_graph_auto_starts_stopped_main_instance_without_lab_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_compose(root)
            _write_config(root)
            t0 = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)
            docker_calls: list[tuple[str, ...]] = []
            container_state = {"vq-memgraph-mage": "exited"}
            fake_driver = mock.MagicMock()

            def fake_docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
                docker_calls.append(args)
                if args[:2] == ("compose", "-f") and args[-2:] == ("up", "-d"):
                    container_state["vq-memgraph-mage"] = "running"
                return _completed()

            attempts = {"count": 0}

            def fake_driver_factory(address: str, auth: tuple[str, str]):
                attempts["count"] += 1
                if attempts["count"] == 1:
                    raise ServiceUnavailable("connection refused")
                self.assertEqual(address, "bolt://localhost:7687")
                self.assertEqual(auth, ("", ""))
                return fake_driver

            with (
                mock.patch.dict(os.environ, {"KB_IDLE_WATCHDOG": "0"}, clear=False),
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "main_root", return_value=root),
                mock.patch.object(instance, "worktrees", return_value={str(root.resolve())}),
                mock.patch.object(instance, "containers", return_value=[]),
                mock.patch.object(instance, "state_of", side_effect=container_state.get),
                mock.patch.object(instance, "_docker", side_effect=fake_docker),
                mock.patch.object(instance, "wait_ready") as wait_ready,
                mock.patch.object(instance, "ensure_watchdog") as watchdog,
                mock.patch.object(instance, "_now", return_value=t0),
                mock.patch.object(graph.GraphDatabase, "driver", side_effect=fake_driver_factory),
                mock.patch.object(graph, "_log_stderr") as log_stderr,
            ):
                os.environ.pop("KB_BOLT", None)
                with graph.Graph(root) as session:
                    self.assertEqual(session.uri, "bolt://localhost:7687")

            self.assertEqual(attempts["count"], 2)
            self.assertEqual(
                docker_calls,
                [("compose", "-f", str(root / instance.COMPOSE), "up", "-d")],
            )
            self.assertNotIn("--profile", docker_calls[0])
            wait_ready.assert_called_once_with("bolt://localhost:7687")
            watchdog.assert_called_once_with(root)
            log_stderr.assert_called_once()
            record = instance.read(root)
            assert record is not None
            self.assertEqual(record["container"], "vq-memgraph-mage")
            self.assertEqual(record["last_used"], "2026-12-28T12:00:00Z")
            fake_driver.close.assert_called_once()

    def test_graph_warm_connect_skips_docker_and_records_activity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_compose(root)
            _write_config(root)
            fake_driver = mock.MagicMock()

            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "ensure_running") as ensure_running,
                mock.patch.object(instance, "record_activity") as record_activity,
                mock.patch.object(instance, "touch") as touch,
                mock.patch.object(graph.GraphDatabase, "driver", return_value=fake_driver),
            ):
                os.environ.pop("KB_BOLT", None)
                with graph.Graph(root) as session:
                    self.assertEqual(session.uri, "bolt://localhost:7687")
            ensure_running.assert_not_called()
            record_activity.assert_called_once_with(root)
            touch.assert_called_once_with(root)

    def test_graph_warm_connect_suppresses_record_activity_failure_without_leaking_driver(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_compose(root)
            _write_config(root)
            for error in (OSError("disk full"), repo.KbError("bad config", code=6), ValueError()):
                with self.subTest(error=type(error).__name__):
                    fake_driver = mock.MagicMock()
                    with (
                        mock.patch.dict(os.environ, {}, clear=False),
                        mock.patch.object(instance, "is_main", return_value=True),
                        mock.patch.object(instance, "record_activity", side_effect=error),
                        mock.patch.object(instance, "touch", side_effect=error),
                        mock.patch.object(graph.GraphDatabase, "driver", return_value=fake_driver),
                    ):
                        os.environ.pop("KB_BOLT", None)
                        with graph.Graph(root) as session:
                            self.assertEqual(session.uri, "bolt://localhost:7687")
                    fake_driver.close.assert_called_once()

    def test_ensure_running_skips_prune_when_running_or_slots_free_and_prunes_at_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = Path(tmp)
            _write_compose(main)
            _write_config(main, max_running=2)
            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "main_root", return_value=main),
                mock.patch.object(instance, "state_of", return_value="running"),
                mock.patch.object(instance, "_prune_locked") as prune_mock,
                mock.patch.object(instance, "wait_ready"),
                mock.patch.object(instance, "ensure_watchdog"),
            ):
                os.environ.pop("KB_BOLT", None)
                instance.ensure_running(main, log=lambda *_: None)
            prune_mock.assert_not_called()

            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "main_root", return_value=main),
                mock.patch.object(instance, "state_of", return_value="exited"),
                mock.patch.object(instance, "running_count", return_value=1),
                mock.patch.object(instance, "_prune_locked") as prune_mock,
                mock.patch.object(instance, "_docker", return_value=_completed()),
                mock.patch.object(instance, "wait_ready"),
                mock.patch.object(instance, "ensure_watchdog"),
            ):
                os.environ.pop("KB_BOLT", None)
                instance.ensure_running(main, log=lambda *_: None)
            prune_mock.assert_not_called()

            counts = iter([2, 1])
            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "main_root", return_value=main),
                mock.patch.object(instance, "state_of", return_value="exited"),
                mock.patch.object(instance, "running_count", side_effect=lambda _r: next(counts)),
                mock.patch.object(instance, "_prune_locked") as prune_mock,
                mock.patch.object(instance, "_docker", return_value=_completed()),
                mock.patch.object(instance, "wait_ready"),
                mock.patch.object(instance, "ensure_watchdog"),
            ):
                os.environ.pop("KB_BOLT", None)
                instance.ensure_running(main, log=lambda *_: None)
            prune_mock.assert_called_once()
            self.assertEqual(prune_mock.call_args.kwargs["exclude"], "vq-memgraph-mage")

    def test_up_starts_watchdog_even_when_wait_ready_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = Path(tmp)
            _write_compose(main)
            _write_config(main)
            with (
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "main_root", return_value=main),
                mock.patch.object(instance, "_prune_locked"),
                mock.patch.object(instance, "state_of", return_value="exited"),
                mock.patch.object(instance, "running_count", return_value=0),
                mock.patch.object(instance, "_docker", return_value=_completed()),
                mock.patch.object(
                    instance, "wait_ready", side_effect=repo.KbError("timeout", code=6)
                ),
                mock.patch.object(instance, "ensure_watchdog") as watchdog,
                self.assertRaises(repo.KbError) as caught,
            ):
                instance.up(main, log=lambda *_: None)
            self.assertEqual(caught.exception.code, 6)
            watchdog.assert_called_once_with(main)

    def test_graph_auto_starts_stopped_linked_worktree_container(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "wt"
            main = Path(tmp) / "main"
            root.mkdir()
            main.mkdir()
            _write_compose(root)
            _write_config(root)
            name = instance.container_name(root)
            t0 = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)
            with mock.patch.object(instance, "_now", return_value=t0 - timedelta(hours=6)):
                instance.write(root, name, 17688, "memgraph/memgraph-mage:3.11.0")

            docker_calls: list[tuple[str, ...]] = []
            states = {name: "exited", "vq-memgraph-mage": "exited"}
            fake_driver = mock.MagicMock()
            attempts = {"count": 0}

            def fake_docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
                docker_calls.append(args)
                if args == ("start", name):
                    states[name] = "running"
                return _completed()

            def fake_driver_factory(address: str, auth: tuple[str, str]):
                attempts["count"] += 1
                if attempts["count"] == 1:
                    raise OSError("connection refused")
                self.assertEqual(address, "bolt://localhost:17688")
                return fake_driver

            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(instance, "is_main", return_value=False),
                mock.patch.object(instance, "main_root", return_value=main),
                mock.patch.object(
                    instance,
                    "worktrees",
                    return_value={str(main.resolve()), str(root.resolve())},
                ),
                mock.patch.object(instance, "containers", return_value=[]),
                mock.patch.object(instance, "state_of", side_effect=states.get),
                mock.patch.object(instance, "_docker", side_effect=fake_docker),
                mock.patch.object(instance, "wait_ready") as wait_ready,
                mock.patch.object(instance, "ensure_watchdog") as watchdog,
                mock.patch.object(instance, "_now", return_value=t0),
                mock.patch.object(graph.GraphDatabase, "driver", side_effect=fake_driver_factory),
                mock.patch.object(graph, "_log_stderr"),
            ):
                os.environ.pop("KB_BOLT", None)
                with graph.Graph(root) as session:
                    self.assertEqual(session.uri, "bolt://localhost:17688")

            self.assertEqual(docker_calls, [("start", name)])
            wait_ready.assert_called_once_with("bolt://localhost:17688")
            watchdog.assert_called_once_with(root)
            record = instance.read(root)
            assert record is not None
            self.assertEqual(record["last_used"], "2026-12-28T12:00:00Z")

    def test_graph_provisions_uninitialized_linked_worktree_on_demand(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "wt"
            root.mkdir()
            fake_driver = mock.MagicMock()

            def fake_ensure_running(target: Path, log: object = None) -> str:
                return "bolt://localhost:17690"

            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(instance, "is_main", return_value=False),
                mock.patch.object(
                    instance, "ensure_running", side_effect=fake_ensure_running
                ) as ensure,
                mock.patch.object(graph.GraphDatabase, "driver", return_value=fake_driver),
            ):
                os.environ.pop("KB_BOLT", None)
                with graph.Graph(root) as session:
                    self.assertEqual(session.uri, "bolt://localhost:17690")
            ensure.assert_called_once()

    def test_kb_bolt_override_never_auto_starts_or_records_activity(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.dict(os.environ, {"KB_BOLT": "bolt://127.0.0.1:19999"}),
            mock.patch.object(instance, "ensure_running") as ensure,
            mock.patch.object(instance, "record_activity") as record,
            mock.patch.object(
                graph.GraphDatabase, "driver", side_effect=ServiceUnavailable("down")
            ),
        ):
            with self.assertRaises(repo.KbError) as caught:
                graph.Graph(Path(tmp))
            self.assertEqual(caught.exception.code, 6)
            ensure.assert_not_called()
            record.assert_not_called()

    def test_reader_session_auto_starts_stopped_instance_without_polluting_stdout(self):
        import io
        from contextlib import contextmanager, redirect_stderr, redirect_stdout
        from types import SimpleNamespace

        from kb import reader

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_compose(root)
            _write_config(root)
            fp = SimpleNamespace(value="fp-current")
            rolled_back = {"count": 0}
            attempts = {"count": 0}

            class FakeTransaction:
                def run(self, query: str, params: object) -> list[object]:
                    return [{"ok": 1}]

                def rollback(self) -> None:
                    rolled_back["count"] += 1

            @contextmanager
            def fake_session(**_kwargs: object):
                yield SimpleNamespace(begin_transaction=FakeTransaction)

            class FakeDriver:
                def verify_connectivity(self) -> None:
                    return None

                def session(self, **kwargs: object):
                    return fake_session(**kwargs)

                def close(self) -> None:
                    return None

            def fake_driver_factory(address: str, auth: tuple[str, str]):
                attempts["count"] += 1
                if attempts["count"] == 1:
                    raise ServiceUnavailable("stopped")
                return FakeDriver()

            def fake_ensure_running(target: Path, log: object = print) -> str:
                if callable(log):
                    log("main instance vq-memgraph-mage at bolt://localhost:7687")
                return "bolt://localhost:7687"

            stdout, stderr = io.StringIO(), io.StringIO()
            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(
                    instance, "ensure_running", side_effect=fake_ensure_running
                ) as ensure,
                mock.patch.object(graph.GraphDatabase, "driver", side_effect=fake_driver_factory),
                mock.patch.object(
                    graph, "meta", return_value={"fingerprint": "fp-current", "schema": 2}
                ),
                mock.patch.object(graph.fingerprint, "compute", return_value=fp),
                mock.patch.object(reader.fingerprint, "compute", return_value=fp),
                mock.patch.object(graph.Graph, "run", return_value=[]),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                os.environ.pop("KB_BOLT", None)
                with reader.session(root, no_sync=True) as tx:
                    self.assertEqual(tx.run("RETURN 1"), [{"ok": 1}])

            ensure.assert_called_once()
            self.assertEqual(attempts["count"], 2)
            self.assertEqual(rolled_back["count"], 1)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("vq-memgraph-mage", stderr.getvalue())


class IdleStopAndPruneTest(unittest.TestCase):
    def test_prune_stops_idle_main_and_lab_and_idle_worktree_and_removes_dead_worktree(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            main = base / "main"
            wt_idle = base / "wt-idle"
            wt_fresh = base / "wt-fresh"
            wt_dead = base / "wt-dead"
            for directory in (main, wt_idle, wt_fresh):
                directory.mkdir()
            _write_compose(main)
            _write_config(main, main_idle_minutes=45, worktree_idle_hours=4)

            now = datetime(2026, 12, 28, 18, 0, 0, tzinfo=UTC)
            with mock.patch.object(instance, "_now", return_value=now - timedelta(minutes=50)):
                instance.write(main, "vq-memgraph-mage", 7687, "memgraph/memgraph-mage:3.11.0")
            with mock.patch.object(instance, "_now", return_value=now - timedelta(hours=5)):
                instance.write(wt_idle, "kb-idle00000001", 17687, "memgraph/memgraph-mage:3.11.0")
            with mock.patch.object(instance, "_now", return_value=now - timedelta(hours=1)):
                instance.write(wt_fresh, "kb-fresh0000002", 17688, "memgraph/memgraph-mage:3.11.0")

            states = {
                "vq-memgraph-mage": "running",
                "vq-memgraph-lab": "running",
                "kb-idle00000001": "running",
                "kb-fresh0000002": "running",
                "kb-dead00000003": "exited",
            }
            starts = {
                "vq-memgraph-mage": now - timedelta(hours=2),
                "kb-idle00000001": now - timedelta(hours=6),
                "kb-fresh0000002": now - timedelta(hours=2),
            }
            linked = [
                instance.Container("kb-dead00000003", "exited", str(wt_dead), 17689),
                instance.Container("kb-fresh0000002", "running", str(wt_fresh), 17688),
                instance.Container("kb-idle00000001", "running", str(wt_idle), 17687),
            ]
            docker_calls: list[tuple[str, ...]] = []
            logs: list[str] = []

            def fake_docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
                docker_calls.append(args)
                if args[0] == "stop":
                    states[args[-1]] = "exited"
                elif args[:2] == ("rm", "-f"):
                    states.pop(args[-1], None)
                return _completed()

            with (
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "main_root", return_value=main),
                mock.patch.object(
                    instance,
                    "worktrees",
                    return_value={
                        str(main.resolve()),
                        str(wt_idle.resolve()),
                        str(wt_fresh.resolve()),
                    },
                ),
                mock.patch.object(instance, "containers", return_value=linked),
                mock.patch.object(instance, "state_of", side_effect=states.get),
                mock.patch.object(instance, "started_at", side_effect=starts.get),
                mock.patch.object(instance, "_docker", side_effect=fake_docker),
                mock.patch.object(instance, "_now", return_value=now),
            ):
                stopped = instance.prune(main, log=logs.append)

            self.assertEqual(stopped, ["vq-memgraph-mage", "kb-dead00000003", "kb-idle00000001"])
            self.assertEqual(
                docker_calls,
                [
                    ("stop", "-t", str(instance.STOP_TIMEOUT_SECONDS), "vq-memgraph-mage"),
                    ("stop", "-t", str(instance.LAB_STOP_TIMEOUT_SECONDS), "vq-memgraph-lab"),
                    ("rm", "-f", "kb-dead00000003"),
                    ("stop", "-t", str(instance.STOP_TIMEOUT_SECONDS), "kb-idle00000001"),
                ],
            )
            self.assertEqual(states["kb-fresh0000002"], "running")

    def test_prune_respects_container_started_at_when_no_instance_file_exists(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = Path(tmp)
            _write_compose(main)
            _write_config(main, main_idle_minutes=45)
            now = datetime(2026, 12, 28, 18, 0, 0, tzinfo=UTC)

            for started_ago, should_stop in (
                (timedelta(minutes=5), False),
                (timedelta(hours=2), True),
            ):
                with self.subTest(started_ago=started_ago):
                    docker_calls: list[tuple[str, ...]] = []

                    def record_docker(
                        *args: str,
                        calls: list[tuple[str, ...]] = docker_calls,
                        **_kw: object,
                    ) -> subprocess.CompletedProcess[str]:
                        calls.append(args)
                        return _completed()

                    with (
                        mock.patch.object(instance, "is_main", return_value=True),
                        mock.patch.object(instance, "main_root", return_value=main),
                        mock.patch.object(
                            instance, "worktrees", return_value={str(main.resolve())}
                        ),
                        mock.patch.object(instance, "containers", return_value=[]),
                        mock.patch.object(
                            instance,
                            "state_of",
                            side_effect=lambda n: "running" if n == "vq-memgraph-mage" else None,
                        ),
                        mock.patch.object(instance, "started_at", return_value=now - started_ago),
                        mock.patch.object(instance, "_docker", side_effect=record_docker),
                        mock.patch.object(instance, "_now", return_value=now),
                    ):
                        stopped = instance.prune(main, log=lambda *_: None)
                    if should_stop:
                        self.assertEqual(stopped, ["vq-memgraph-mage"])
                        self.assertEqual(
                            docker_calls,
                            [
                                (
                                    "stop",
                                    "-t",
                                    str(instance.STOP_TIMEOUT_SECONDS),
                                    "vq-memgraph-mage",
                                )
                            ],
                        )
                    else:
                        self.assertEqual(stopped, [])
                        self.assertEqual(docker_calls, [])

    def test_prune_skips_idle_container_when_kb_lock_or_backup_lock_is_held(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = Path(tmp)
            _write_compose(main)
            _write_config(main, main_idle_minutes=45)
            now = datetime(2026, 12, 28, 18, 0, 0, tzinfo=UTC)
            with mock.patch.object(instance, "_now", return_value=now - timedelta(hours=2)):
                instance.write(main, "vq-memgraph-mage", 7687, "memgraph/memgraph-mage:3.11.0")

            def run_prune() -> list[str]:
                with (
                    mock.patch.object(instance, "is_main", return_value=True),
                    mock.patch.object(instance, "main_root", return_value=main),
                    mock.patch.object(instance, "worktrees", return_value={str(main.resolve())}),
                    mock.patch.object(instance, "containers", return_value=[]),
                    mock.patch.object(
                        instance,
                        "state_of",
                        side_effect=lambda n: "running" if n == "vq-memgraph-mage" else None,
                    ),
                    mock.patch.object(
                        instance, "started_at", return_value=now - timedelta(hours=3)
                    ),
                    mock.patch.object(instance, "_docker") as docker_mock,
                    mock.patch.object(instance, "_now", return_value=now),
                ):
                    stopped = instance.prune(main, log=lambda *_: None)
                    docker_mock.assert_not_called()
                    return stopped

            with lock.held(main, shared=True):
                self.assertEqual(run_prune(), [])

            backup_lock = main / instance.BACKUP_LOCK
            backup_lock.parent.mkdir(parents=True, exist_ok=True)
            with backup_lock.open("a+", encoding="utf-8") as handle:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    self.assertEqual(run_prune(), [])
                finally:
                    fcntl.flock(handle, fcntl.LOCK_UN)

    def test_prune_holds_shared_backup_lock_across_docker_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = Path(tmp)
            _write_compose(main)
            _write_config(main, main_idle_minutes=45)
            now = datetime(2026, 12, 28, 18, 0, 0, tzinfo=UTC)
            with mock.patch.object(instance, "_now", return_value=now - timedelta(hours=2)):
                instance.write(main, "vq-memgraph-mage", 7687, "memgraph/memgraph-mage:3.11.0")

            lock_path = main / instance.BACKUP_LOCK
            locked_during_stop = {"observed": False}

            def fake_docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
                if args[0] == "stop" and args[-1] == "vq-memgraph-mage":
                    with (
                        lock_path.open("a+", encoding="utf-8") as probe,
                        self.assertRaises(BlockingIOError),
                    ):
                        fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked_during_stop["observed"] = True
                return _completed()

            with (
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "main_root", return_value=main),
                mock.patch.object(instance, "worktrees", return_value={str(main.resolve())}),
                mock.patch.object(instance, "containers", return_value=[]),
                mock.patch.object(
                    instance,
                    "state_of",
                    side_effect=lambda n: "running" if n == "vq-memgraph-mage" else None,
                ),
                mock.patch.object(instance, "started_at", return_value=now - timedelta(hours=3)),
                mock.patch.object(instance, "_docker", side_effect=fake_docker),
                mock.patch.object(instance, "_now", return_value=now),
            ):
                stopped = instance.prune(main, log=lambda *_: None)

            self.assertEqual(stopped, ["vq-memgraph-mage"])
            self.assertTrue(locked_during_stop["observed"])
            with lock_path.open("a+", encoding="utf-8") as probe:
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(probe, fcntl.LOCK_UN)

    def test_prune_status_and_watchdog_use_main_config_over_linked_worktree_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            main = base / "main"
            wt = base / "wt"
            main.mkdir()
            wt.mkdir()
            _write_compose(main)
            _write_compose(wt)
            _write_config(main, main_idle_minutes=None, worktree_idle_hours=None, idle_days=7)
            _write_config(wt, main_idle_minutes=15, worktree_idle_hours=1)
            now = datetime(2026, 12, 28, 18, 0, 0, tzinfo=UTC)
            with mock.patch.object(instance, "_now", return_value=now - timedelta(hours=2)):
                instance.write(main, "vq-memgraph-mage", 7687, "memgraph/memgraph-mage:3.11.0")
                instance.write(wt, "kb-wt0000000001", 17687, "memgraph/memgraph-mage:3.11.0")
            linked = [instance.Container("kb-wt0000000001", "running", str(wt), 17687)]

            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(instance, "is_main", return_value=False),
                mock.patch.object(instance, "main_root", return_value=main),
                mock.patch.object(
                    instance,
                    "worktrees",
                    return_value={str(main.resolve()), str(wt.resolve())},
                ),
                mock.patch.object(instance, "containers", return_value=linked),
                mock.patch.object(instance, "state_of", return_value="running"),
                mock.patch.object(instance, "started_at", return_value=now - timedelta(hours=3)),
                mock.patch.object(instance, "_docker") as docker_mock,
                mock.patch.object(instance, "_now", return_value=now),
            ):
                os.environ.pop("KB_BOLT", None)
                self.assertEqual(instance.prune(wt, log=lambda *_: None), [])
                docker_mock.assert_not_called()
                self.assertEqual(
                    instance.next_idle_delay(wt),
                    (timedelta(days=7) - timedelta(hours=2)).total_seconds(),
                )
                rendered = "\n".join(instance.status(wt))
            self.assertIn("idle auto-stop: main disabled, worktree 168h", rendered)

    def test_up_does_not_prune_its_own_running_container(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = Path(tmp)
            _write_compose(main)
            _write_config(main, main_idle_minutes=45)
            now = datetime(2026, 12, 28, 18, 0, 0, tzinfo=UTC)
            with mock.patch.object(instance, "_now", return_value=now - timedelta(hours=3)):
                instance.write(main, "vq-memgraph-mage", 7687, "memgraph/memgraph-mage:3.11.0")

            with (
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "main_root", return_value=main),
                mock.patch.object(instance, "worktrees", return_value={str(main.resolve())}),
                mock.patch.object(instance, "containers", return_value=[]),
                mock.patch.object(instance, "state_of", return_value="running"),
                mock.patch.object(instance, "_docker") as docker_mock,
                mock.patch.object(instance, "wait_ready"),
                mock.patch.object(instance, "ensure_watchdog"),
                mock.patch.object(instance, "_now", return_value=now),
            ):
                address = instance.up(main, log=lambda *_: None)
            self.assertEqual(address, "bolt://localhost:7687")
            docker_mock.assert_not_called()
            record = instance.read(main)
            assert record is not None
            self.assertEqual(record["last_used"], "2026-12-28T18:00:00Z")

    def test_down_in_main_includes_lab_profile_and_stops_watchdog_when_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = Path(tmp)
            _write_compose(main)
            _write_config(main)
            instance.write(main, "vq-memgraph-mage", 7687, "memgraph/memgraph-mage:3.11.0")
            docker_calls: list[tuple[str, ...]] = []

            with (
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "main_root", return_value=main),
                mock.patch.object(
                    instance,
                    "_docker",
                    side_effect=lambda *args, **kw: (docker_calls.append(args), _completed())[1],
                ),
                mock.patch.object(instance, "running_count", return_value=0),
                mock.patch.object(instance, "_stop_watchdog") as stop_watchdog,
            ):
                instance.down(main, log=lambda *_: None)

            self.assertEqual(
                docker_calls,
                [
                    (
                        "compose",
                        "-f",
                        str(main / instance.COMPOSE),
                        "--profile",
                        "lab",
                        "down",
                        "-t",
                        str(instance.STOP_TIMEOUT_SECONDS),
                    )
                ],
            )
            self.assertIsNone(instance.read(main))
            stop_watchdog.assert_called_once_with(main)


class WatchdogTest(unittest.TestCase):
    def test_ensure_watchdog_spawns_detached_process_without_pycache_prefix(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = Path(tmp)
            _write_compose(main)
            _write_config(main)
            with (
                mock.patch.dict(
                    os.environ,
                    {"PYTHONPYCACHEPREFIX": str(main / "ephemeral-mcp-cache")},
                    clear=False,
                ),
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "main_root", return_value=main),
                mock.patch.object(instance.subprocess, "Popen") as popen,
            ):
                os.environ.pop("KB_BOLT", None)
                os.environ.pop("KB_IDLE_WATCHDOG", None)
                os.environ.pop("CI", None)
                self.assertTrue(instance.ensure_watchdog(main))

            popen.assert_called_once()
            cmd = popen.call_args.args[0]
            self.assertEqual(
                cmd,
                [sys.executable, "-P", "-m", "kb.instance", "--watch", str(main.resolve())],
            )
            kwargs = popen.call_args.kwargs
            self.assertEqual(kwargs["cwd"], str(main.resolve()))
            self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
            self.assertIs(kwargs["stdout"], subprocess.DEVNULL)
            self.assertIs(kwargs["stderr"], subprocess.DEVNULL)
            self.assertTrue(kwargs["close_fds"])
            self.assertTrue(kwargs["start_new_session"])
            self.assertNotIn("PYTHONPYCACHEPREFIX", kwargs["env"])

    def test_ensure_watchdog_prefers_main_venv_python_when_watch_supported(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            main = base / "main"
            wt = base / "wt"
            main.mkdir()
            wt.mkdir()
            _write_compose(main)
            _write_config(main)
            main_python = main / ".venv" / "bin" / "python"
            main_python.parent.mkdir(parents=True, exist_ok=True)
            main_python.write_text("#!/bin/sh\n", encoding="utf-8")
            main_python.chmod(0o755)

            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(instance, "is_main", return_value=False),
                mock.patch.object(instance, "main_root", return_value=main),
                mock.patch.object(instance.subprocess, "Popen") as popen,
            ):
                os.environ.pop("KB_BOLT", None)
                os.environ.pop("KB_IDLE_WATCHDOG", None)
                os.environ.pop("CI", None)
                # Without _instance_watchdog.py in main, fall back to sys.executable.
                self.assertTrue(instance.ensure_watchdog(wt))
                self.assertEqual(popen.call_args.args[0][0], sys.executable)

                marker = main / "tools/kb/src/kb/_instance_watchdog.py"
                marker.parent.mkdir(parents=True, exist_ok=True)
                marker.write_text("", encoding="utf-8")
                self.assertTrue(instance.ensure_watchdog(wt))
                self.assertEqual(popen.call_args.args[0][0], str(main_python.resolve()))

    def test_ensure_watchdog_skips_in_ci_when_disabled_or_when_already_locked(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = Path(tmp)
            _write_compose(main)
            _write_config(main)

            with (
                mock.patch.dict(os.environ, {"CI": "true"}, clear=False),
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "main_root", return_value=main),
                mock.patch.object(instance.subprocess, "Popen") as popen,
            ):
                os.environ.pop("KB_BOLT", None)
                os.environ.pop("KB_IDLE_WATCHDOG", None)
                self.assertFalse(instance.ensure_watchdog(main))
                popen.assert_not_called()

            lock_path = main / instance.WATCHDOG_FILE
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            with lock_path.open("a+", encoding="utf-8") as handle:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                handle.write(json.dumps({"pid": 424242}) + "\n")
                handle.flush()
                try:
                    with (
                        mock.patch.dict(os.environ, {}, clear=False),
                        mock.patch.object(instance, "is_main", return_value=True),
                        mock.patch.object(instance, "main_root", return_value=main),
                        mock.patch.object(instance.subprocess, "Popen") as popen,
                    ):
                        os.environ.pop("KB_BOLT", None)
                        os.environ.pop("KB_IDLE_WATCHDOG", None)
                        os.environ.pop("CI", None)
                        self.assertEqual(instance.watchdog_pid(main), 424242)
                        self.assertFalse(instance.ensure_watchdog(main))
                        popen.assert_not_called()
                finally:
                    fcntl.flock(handle, fcntl.LOCK_UN)

    def test_watch_loop_prunes_sleeps_clamped_delay_and_exits_when_idle_containers_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = Path(tmp)
            _write_compose(main)
            _write_config(main, main_idle_minutes=45)
            slept: list[float] = []
            delays = iter([900.0, 1.0, None])

            with (
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "main_root", return_value=main),
                mock.patch.object(
                    _instance_watchdog.importlib,
                    "import_module",
                    wraps=_instance_watchdog.importlib.import_module,
                ) as import_mod,
                mock.patch.object(instance, "_prune_locked", return_value=[]) as prune_mock,
                mock.patch.object(
                    instance, "next_idle_delay", side_effect=lambda root: next(delays)
                ),
            ):
                rc = instance.watch(main, sleep=slept.append)

            self.assertEqual(rc, 0)
            import_mod.assert_any_call("kb.publication")
            self.assertEqual(prune_mock.call_count, 3)
            self.assertEqual(
                slept, [instance.WATCHDOG_MAX_POLL_SECONDS, instance.WATCHDOG_MIN_POLL_SECONDS]
            )
            self.assertIsNone(instance.watchdog_pid(main))

    def test_watch_releases_watchdog_lock_inside_instance_lock_and_stop_sends_sigusr1(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = Path(tmp)
            _write_compose(main)
            _write_config(main)
            pid_on_instance_unlock: list[int | None] = []
            real_instance_lock = instance._instance_lock

            @contextmanager
            def spy_instance_lock(root: Path):
                with real_instance_lock(root):
                    try:
                        yield
                    finally:
                        pid_on_instance_unlock.append(instance.watchdog_pid(root))

            with (
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "main_root", return_value=main),
                mock.patch.object(instance, "_instance_lock", side_effect=spy_instance_lock),
                mock.patch.object(instance, "_prune_locked", return_value=[]),
                mock.patch.object(instance, "next_idle_delay", return_value=None),
            ):
                self.assertEqual(instance.watch(main), 0)
            self.assertEqual(pid_on_instance_unlock, [None])

            with (
                mock.patch.object(_instance_watchdog, "watchdog_pid", return_value=424242),
                mock.patch.object(_instance_watchdog.os, "kill") as kill_mock,
            ):
                _instance_watchdog.stop_watchdog(main)
            kill_mock.assert_called_once_with(424242, signal.SIGUSR1)

    def test_watch_cli_wakes_on_sigusr1_drains_pipe_and_continues_until_idle_clear(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = Path(tmp)
            cycles = {"count": 0}

            def fake_watch(root, *, sleep, stop_requested):
                self.assertEqual(root, main)
                self.assertFalse(stop_requested())
                os.kill(os.getpid(), signal.SIGUSR1)
                sleep(0.5)
                cycles["count"] += 1
                self.assertFalse(stop_requested())
                # Pipe must have been drained so a subsequent short sleep actually waits.
                start = _instance_watchdog.time.monotonic()
                sleep(0.05)
                self.assertGreaterEqual(_instance_watchdog.time.monotonic() - start, 0.03)
                return 0

            with mock.patch.object(_instance_watchdog, "watch", side_effect=fake_watch):
                self.assertEqual(_instance_watchdog.watch_cli(["--watch", str(main)]), 0)
            self.assertEqual(cycles["count"], 1)

    def test_watch_exits_immediately_when_another_watchdog_holds_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = Path(tmp)
            lock_path = main / instance.WATCHDOG_FILE
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            with lock_path.open("a+", encoding="utf-8") as handle:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    with (
                        mock.patch.object(instance, "is_main", return_value=True),
                        mock.patch.object(instance, "main_root", return_value=main),
                        mock.patch.object(instance, "_prune_locked") as prune_mock,
                    ):
                        self.assertEqual(instance.watch(main), 0)
                        prune_mock.assert_not_called()
                finally:
                    fcntl.flock(handle, fcntl.LOCK_UN)

    def test_try_exclusive_reports_busy_when_lock_is_held_and_cleans_up_when_free(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with lock.try_exclusive(root) as acquired:
                self.assertTrue(acquired)
                self.assertTrue(lock.holds_exclusive(root))
                with lock.try_exclusive(root) as nested:
                    self.assertFalse(nested)
            self.assertFalse(lock.holds_exclusive(root))
            self.assertEqual((root / lock.PATH).read_text(encoding="utf-8"), "")

            with lock.held(root, timeout=5, shared=True), lock.try_exclusive(root) as acquired:
                self.assertFalse(acquired)

    def test_watch_exits_after_consecutive_docker_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = Path(tmp)
            slept: list[float] = []
            with (
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "main_root", return_value=main),
                mock.patch.object(
                    instance,
                    "_prune_locked",
                    side_effect=repo.KbError("docker daemon offline", code=6),
                ) as prune_mock,
            ):
                rc = instance.watch(main, sleep=slept.append)
            self.assertEqual(rc, 0)
            self.assertEqual(prune_mock.call_count, instance.WATCHDOG_MAX_ERRORS)
            self.assertEqual(
                slept, [instance.WATCHDOG_MAX_POLL_SECONDS] * (instance.WATCHDOG_MAX_ERRORS - 1)
            )

    def test_next_idle_delay_and_status_report_main_lab_worktree_and_watchdog(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            main = base / "main"
            wt = base / "wt"
            main.mkdir()
            wt.mkdir()
            _write_compose(main)
            _write_config(main, main_idle_minutes=45, worktree_idle_hours=4)
            now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)
            with mock.patch.object(instance, "_now", return_value=now - timedelta(minutes=30)):
                instance.write(main, "vq-memgraph-mage", 7687, "memgraph/memgraph-mage:3.11.0")
            with mock.patch.object(
                instance, "_now", return_value=now - timedelta(hours=3, minutes=50)
            ):
                instance.write(wt, "kb-abcdef012345", 17687, "memgraph/memgraph-mage:3.11.0")
            linked = [instance.Container("kb-abcdef012345", "running", str(wt), 17687)]

            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(instance, "is_main", return_value=True),
                mock.patch.object(instance, "main_root", return_value=main),
                mock.patch.object(instance, "containers", return_value=linked),
                mock.patch.object(
                    instance,
                    "state_of",
                    side_effect=lambda n: "running" if n == "vq-memgraph-mage" else None,
                ),
                mock.patch.object(instance, "started_at", return_value=now - timedelta(hours=5)),
                mock.patch.object(instance, "_now", return_value=now),
            ):
                os.environ.pop("KB_BOLT", None)
                # Main has 15 min remaining; linked worktree has 10 min remaining.
                self.assertEqual(instance.next_idle_delay(main), 600.0)
                lines = instance.status(main)
            rendered = "\n".join(lines)
            self.assertIn("vq-memgraph-mage", rendered)
            self.assertIn("last used 2026-12-28T11:30:00Z", rendered)
            self.assertIn("lab instance vq-memgraph-lab: absent (profile: lab)", rendered)
            self.assertIn("idle auto-stop: main 45m, worktree 4h; watchdog inactive", rendered)
            self.assertIn("running: 2 of [instances] max_running 3", rendered)

    def test_linked_container_matches_bind_mount_owner_on_linux_and_uses_root_elsewhere(self):
        for platform, expect_owner in (("linux", True), ("darwin", False)):
            with self.subTest(platform=platform), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                main = base / "main"
                wt = base / "wt"
                main.mkdir()
                wt.mkdir()
                _write_compose(wt)
                _write_config(wt)
                service = instance.compose(wt)
                docker_calls: list[tuple[str, ...]] = []

                with (
                    mock.patch.object(instance.sys, "platform", platform),
                    mock.patch.object(instance, "running_count", return_value=0),
                    mock.patch.object(instance, "_free_port", return_value=17687),
                    mock.patch.object(instance, "common_dir", return_value=main / ".git"),
                    mock.patch.object(
                        instance,
                        "_docker",
                        side_effect=lambda *args, calls=docker_calls, **_kw: (
                            calls.append(args),
                            _completed(),
                        )[1],
                    ),
                ):
                    port = instance._launch_linked_container(
                        wt, "kb-test00000001", None, None, service
                    )

                self.assertEqual(port, 17687)
                self.assertEqual(len(docker_calls), 1)
                args = docker_calls[0]
                user_arg = args[args.index("--user") + 1]
                lib_stat = (wt / instance.DATA / "lib").stat()
                expected = f"{lib_stat.st_uid}:{lib_stat.st_gid}" if expect_owner else "root"
                self.assertEqual(user_arg, expected)


if __name__ == "__main__":
    unittest.main()
