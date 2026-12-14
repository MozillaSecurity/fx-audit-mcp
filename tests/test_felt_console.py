"""Tests for felt/console.py.

`start()` needs a Firefox checkout and `mach python`, so it is exercised
only for the checks it makes before launching anything. The rest -- the
environment it hands mach, teardown, and the CLI -- needs neither.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from fx_audit_mcp.felt.console import FeltConsole, _inherited_env, main


class TestInheritedEnv:
    def test_the_caller_environment_is_carried_through(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("FXE_TEST_MARKER", "kept")
        assert _inherited_env()["FXE_TEST_MARKER"] == "kept"

    def test_a_felt_bypass_is_stripped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The console exists so a *real* session can run; an inherited bypass
        would defeat that, and the fork's own harness drops it for the same
        reason."""
        monkeypatch.setenv("MOZ_BYPASS_FELT", "1")
        assert "MOZ_BYPASS_FELT" not in _inherited_env()

    def test_absent_bypass_is_not_an_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("MOZ_BYPASS_FELT", raising=False)
        assert "MOZ_BYPASS_FELT" not in _inherited_env()


class TestStartRefusesABadCheckout:
    """Both paths are checked before anything is launched, so the error names
    what is missing rather than surfacing as a mach failure."""

    def test_a_root_without_mach_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError, match="mach"):
            FeltConsole(tmp_path).start()

    def test_a_root_without_the_harness_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "mach").write_text("")
        with pytest.raises(FileNotFoundError, match="enterprise test harness"):
            FeltConsole(tmp_path).start()


class TestStop:
    # The fake process has to be injected: start() needs mach and a checkout,
    # so there is no public route to a FeltConsole holding a live one.
    # pylint: disable=protected-access

    def test_stop_without_a_start_is_safe(self, tmp_path: Path) -> None:
        FeltConsole(tmp_path).stop()

    def test_stop_is_idempotent(self, tmp_path: Path) -> None:
        console = FeltConsole(tmp_path)
        console.stop()
        console.stop()

    def test_a_live_process_is_stopped_by_closing_its_stdin(
        self, tmp_path: Path, mocker: Any
    ) -> None:
        """Closing stdin is the signal; a signal is not.

        `terminate()` reaches mach, the wrapper. Its Python child never sees
        it, so the launcher's teardown does not run and both servers are left
        holding their ports.
        """
        console = FeltConsole(tmp_path)
        proc = mocker.MagicMock()
        proc.poll.return_value = None
        console._proc = proc
        console.stop()
        proc.stdin.close.assert_called_once()
        proc.terminate.assert_not_called()
        assert console._proc is None

    def test_a_process_that_ignores_eof_is_terminated_then_killed(
        self, tmp_path: Path, mocker: Any
    ) -> None:
        console = FeltConsole(tmp_path)
        proc = mocker.MagicMock()
        proc.poll.return_value = None
        proc.wait.side_effect = subprocess.TimeoutExpired(cmd="mach", timeout=15)
        console._proc = proc
        console.stop()
        proc.stdin.close.assert_called_once()
        proc.terminate.assert_called_once()
        proc.kill.assert_called_once()

    def test_an_already_exited_process_is_not_signalled(
        self, tmp_path: Path, mocker: Any
    ) -> None:
        console = FeltConsole(tmp_path)
        proc = mocker.MagicMock()
        proc.poll.return_value = 0
        console._proc = proc
        console.stop()
        proc.terminate.assert_not_called()


class TestContextManager:
    def test_exit_stops_the_servers(self, tmp_path: Path, mocker: Any) -> None:
        stop = mocker.patch.object(FeltConsole, "stop")
        mocker.patch.object(FeltConsole, "start")
        with FeltConsole(tmp_path):
            pass
        stop.assert_called_once()

    def test_exit_stops_them_after_an_exception(
        self, tmp_path: Path, mocker: Any
    ) -> None:
        stop = mocker.patch.object(FeltConsole, "stop")
        mocker.patch.object(FeltConsole, "start")
        with pytest.raises(ValueError), FeltConsole(tmp_path):
            raise ValueError("boom")
        stop.assert_called_once()


class TestMain:
    def test_it_refuses_a_root_that_is_not_a_checkout(
        self, tmp_path: Path, mocker: Any
    ) -> None:
        mocker.patch("sys.argv", ["console", str(tmp_path)])
        with pytest.raises((FileNotFoundError, SystemExit)):
            main()


class TestMainRunsTheServers:
    def test_it_prints_the_endpoints_and_stops_on_interrupt(
        self, tmp_path: Path, mocker: Any, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """The CLI exists so a human can hold a console open; Ctrl-C must
        still tear the servers down."""
        endpoints = mocker.MagicMock(
            console_url="http://127.0.0.1:1",
            sso_url="http://127.0.0.1:2",
            cookie_name="n",
            cookie_value="v",
        )
        mocker.patch.object(FeltConsole, "start", return_value=endpoints)
        stop = mocker.patch.object(FeltConsole, "stop")
        mocker.patch("time.sleep", side_effect=KeyboardInterrupt)
        mocker.patch("sys.argv", ["console", str(tmp_path)])
        assert main() == 0
        out = capsys.readouterr().out
        assert "MOZ_ENTERPRISE_CONSOLE_URL=http://127.0.0.1:1" in out
        assert "cookie=n=v" in out
        stop.assert_called_once()


class TestStartDrivesTheLauncher:
    """`start()` past its checkout checks, with a stand-in for `mach python`.

    The real launcher needs the fork, but everything this method decides --
    the command, the environment the handler reads, and the URLs built from
    the port file -- does not.
    """

    def _checkout(self, tmp_path: Path) -> Path:
        (tmp_path / "mach").write_text("")
        harness = tmp_path / "testing" / "enterprise"
        harness.mkdir(parents=True)
        (harness / "felt_tests.py").write_text("")
        return tmp_path

    def _popen(self, mocker: Any, ports: dict[str, object] | None) -> Any:
        """Stand in for `mach python`, writing the port file it would write."""

        def fake(cmd: list[str], **kwargs: Any) -> Any:
            if ports is not None:
                target = Path(cmd[cmd.index("--port-file") + 1])
                target.write_text(json.dumps(ports), encoding="utf-8")
            proc = mocker.MagicMock()
            proc.poll.return_value = None
            fake.env = kwargs.get("env")  # type: ignore[attr-defined]
            fake.cmd = cmd  # type: ignore[attr-defined]
            return proc

        return mocker.patch("subprocess.Popen", side_effect=fake), fake

    def test_the_endpoints_are_built_from_the_port_file(
        self, tmp_path: Path, mocker: Any
    ) -> None:
        """`localhost`, not 127.0.0.1: the handlers build internal links that
        way and set the cookie with `Domain=localhost`, and the FeltWindow
        actor's match pattern is derived from the console address."""
        self._popen(
            mocker,
            {
                "console_port": 5001,
                "sso_port": 5002,
                "cookie_name": "n",
                "cookie_value": "v",
            },
        )
        endpoints = FeltConsole(self._checkout(tmp_path)).start()
        assert endpoints.console_url == "http://localhost:5001"
        assert endpoints.sso_url == "http://localhost:5002"
        assert (endpoints.cookie_name, endpoints.cookie_value) == ("n", "v")

    def test_the_run_config_is_passed_through_the_environment(
        self, tmp_path: Path, mocker: Any
    ) -> None:
        """The handler class crosses a multiprocessing boundary, so anything
        held on the class would be lost under forkserver or spawn."""
        _, fake = self._popen(
            mocker,
            {
                "console_port": 1,
                "sso_port": 2,
                "cookie_name": "n",
                "cookie_value": "v",
            },
        )
        console = FeltConsole(
            self._checkout(tmp_path), extra_prefs={"fuzzing.enabled": True}
        )
        console.start()
        env = fake.env
        assert json.loads(env["FXE_AUDIT_EXTRA_PREFS"]) == {"fuzzing.enabled": True}
        assert env["PYTHONPATH"] == "testing/enterprise"
        assert "--port-file" in fake.cmd

    def test_a_dlp_module_is_only_passed_when_set(
        self, tmp_path: Path, mocker: Any
    ) -> None:
        _, fake = self._popen(
            mocker,
            {
                "console_port": 1,
                "sso_port": 2,
                "cookie_name": "n",
                "cookie_value": "v",
            },
        )
        FeltConsole(self._checkout(tmp_path)).start()
        assert "FXE_AUDIT_DLP_WASM" not in fake.env

    def test_servers_that_exit_before_binding_report_the_stderr(
        self, tmp_path: Path, mocker: Any
    ) -> None:
        """A failed handshake is otherwise invisible from this side."""

        def fake(_cmd: list[str], **_k: Any) -> Any:
            proc = mocker.MagicMock()
            proc.poll.return_value = 1
            proc.returncode = 1
            proc.stderr.read.return_value = b"ImportError: no felt_tests"
            return proc

        mocker.patch("subprocess.Popen", side_effect=fake)
        with pytest.raises(RuntimeError, match="exited before binding") as exc:
            FeltConsole(self._checkout(tmp_path)).start()
        assert "ImportError: no felt_tests" in str(exc.value)

    def test_servers_that_never_bind_time_out_with_a_diagnosis(
        self, tmp_path: Path, mocker: Any
    ) -> None:
        """Binding is port 0 written back, so a timeout means mach itself
        never got as far as importing felt_tests."""
        self._popen(mocker, None)
        mocker.patch("fx_audit_mcp.felt.console.BIND_TIMEOUT_S", 0)
        with pytest.raises(RuntimeError, match="did not bind"):
            FeltConsole(self._checkout(tmp_path)).start()

    def test_it_polls_until_the_port_file_appears(
        self, tmp_path: Path, mocker: Any
    ) -> None:
        """The servers bind port 0 and write the result back, so the file
        does not exist when Popen returns."""
        state = {"calls": 0, "target": Path()}

        def fake(cmd: list[str], **_k: Any) -> Any:
            state["target"] = Path(cmd[cmd.index("--port-file") + 1])
            proc = mocker.MagicMock()
            proc.poll.return_value = None
            return proc

        def slept(_s: float) -> None:
            state["calls"] += 1  # type: ignore[operator]
            if state["calls"] == 2:
                Path(state["target"]).write_text(
                    json.dumps(
                        {
                            "console_port": 9,
                            "sso_port": 10,
                            "cookie_name": "n",
                            "cookie_value": "v",
                        }
                    ),
                    encoding="utf-8",
                )

        mocker.patch("subprocess.Popen", side_effect=fake)
        mocker.patch("time.sleep", side_effect=slept)
        endpoints = FeltConsole(self._checkout(tmp_path)).start()
        assert endpoints.console_url == "http://localhost:9"
        assert state["calls"] >= 2

    def test_an_unexpected_failure_does_not_strand_the_launcher(
        self, tmp_path: Path, mocker: Any
    ) -> None:
        """Orphaned servers keep their ports and collide with the next run."""

        mocker.patch("json.loads", side_effect=RuntimeError("boom"))
        stop = mocker.patch.object(FeltConsole, "stop")
        console = FeltConsole(self._checkout(tmp_path))

        def capture(c: list[str], **_k: Any) -> Any:
            Path(c[c.index("--port-file") + 1]).write_text("{}", encoding="utf-8")
            proc = mocker.MagicMock()
            proc.poll.return_value = None
            return proc

        mocker.patch("subprocess.Popen", side_effect=capture)
        with pytest.raises(RuntimeError, match="boom"):
            console.start()
        stop.assert_called_once()


class TestRelativePathsResolveAgainstOurDirectory:
    """A relative root was checked here and used over there.

    `start()` verifies `<root>/mach` from the MCP server's own directory,
    then launches it with `cwd=<root>`. For a relative root that is two
    different places: `src_checkout/mach` exists from here, and is looked up
    as `src_checkout/src_checkout/mach` from there. A relative `dlp_wasm`
    splits the same way -- the caller names a file in their directory, the
    server reads it from the checkout -- so Felt could serve a different
    file with the same name.
    """

    def _checkout(self, root: Path) -> Path:
        root.mkdir(parents=True, exist_ok=True)
        (root / "mach").write_text("")
        harness = root / "testing" / "enterprise"
        harness.mkdir(parents=True)
        (harness / "felt_tests.py").write_text("")
        return root

    def test_a_relative_root_becomes_the_directory_the_caller_meant(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        checkout = self._checkout(tmp_path / "src_checkout")
        monkeypatch.chdir(tmp_path)
        console = FeltConsole(Path("src_checkout"))
        assert console._root == checkout.resolve()

    def test_the_mach_command_is_absolute(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mocker: Any
    ) -> None:
        """`cwd` is the checkout, so a relative command would miss."""
        self._checkout(tmp_path / "src_checkout")
        monkeypatch.chdir(tmp_path)
        seen: dict[str, Any] = {}

        def fake(cmd: list[str], **kwargs: Any) -> Any:
            seen["cmd"], seen["cwd"] = cmd, kwargs.get("cwd")
            target = Path(cmd[cmd.index("--port-file") + 1])
            target.write_text(
                json.dumps(
                    {
                        "console_port": 1,
                        "sso_port": 2,
                        "cookie_name": "n",
                        "cookie_value": "v",
                    }
                ),
                encoding="utf-8",
            )
            proc = mocker.MagicMock()
            proc.poll.return_value = None
            return proc

        mocker.patch("subprocess.Popen", side_effect=fake)
        FeltConsole(Path("src_checkout")).start()
        assert Path(seen["cmd"][0]).is_absolute()
        assert Path(seen["cmd"][0]).is_file()
        # The command resolves from the directory it is launched in.
        assert (Path(seen["cwd"]) / seen["cmd"][0]).is_file()

    def test_a_relative_dlp_wasm_is_our_file_not_the_checkout_s(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        checkout = self._checkout(tmp_path / "src_checkout")
        ours = tmp_path / "content_analysis_wasm.wasm"
        ours.write_bytes(b"ours")
        (checkout / "content_analysis_wasm.wasm").write_bytes(b"theirs")
        monkeypatch.chdir(tmp_path)
        console = FeltConsole(
            Path("src_checkout"), dlp_wasm=Path("content_analysis_wasm.wasm")
        )
        assert console.dlp_wasm == ours.resolve()
        assert console.dlp_wasm is not None
        assert console.dlp_wasm.read_bytes() == b"ours"

    def test_no_dlp_wasm_stays_none(self, tmp_path: Path) -> None:
        assert FeltConsole(self._checkout(tmp_path)).dlp_wasm is None


class TestShutdownReachesThroughAWrapper:
    """The leak this fixes, reproduced through a real subprocess wrapper.

    `FeltConsole.stop()` signalled `mach`, which is a wrapper: its Python
    child never received the signal, so the launcher's teardown never ran and
    the console and SSO servers survived holding their ports. The wrapper
    here stands in for mach -- a process that execs a child and passes its
    own stdin down. Closing stdin from the top reaches the grandchild; that
    is the property the fix depends on.
    """

    WRAPPER = (
        "import subprocess,sys\n"
        "c = subprocess.Popen([sys.executable, sys.argv[1]])\n"
        "sys.exit(c.wait())\n"
    )
    CHILD = (
        "import sys, pathlib\n"
        "sys.stdin.read()\n"
        "pathlib.Path(sys.argv[0] + '.exited').write_text('1')\n"
    )

    def test_closing_stdin_tears_down_the_whole_chain(self, tmp_path: Path) -> None:
        wrapper = tmp_path / "wrapper.py"
        child = tmp_path / "child.py"
        wrapper.write_text(self.WRAPPER)
        child.write_text(self.CHILD)

        proc = subprocess.Popen(  # pylint: disable=consider-using-with
            [sys.executable, str(wrapper), str(child)],
            stdin=subprocess.PIPE,
        )
        try:
            # Still running: the grandchild is blocked reading stdin.
            with pytest.raises(subprocess.TimeoutExpired):
                proc.wait(timeout=1)
            assert not (tmp_path / "child.py.exited").is_file()

            assert proc.stdin is not None
            proc.stdin.close()
            assert proc.wait(timeout=15) == 0
            # The grandchild ran its teardown, two levels below the close.
            assert (tmp_path / "child.py.exited").is_file()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
