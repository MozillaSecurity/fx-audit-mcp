"""Tests for android_browser_evaluator.py."""

import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from grizzly.target import TargetLaunchError, TargetLaunchTimeout
from grizzly.target.fenix_target import FenixTarget
from pytest_mock import MockerFixture

from fx_audit_mcp.android_browser_evaluator import (
    LAUNCH_TIMEOUT,
    _FxAuditFenixTarget,
    android_browser_evaluator,
)
from fx_audit_mcp.models import BrowserCrashInfo, CrashLogPaths

android_module = sys.modules["fx_audit_mcp.android_browser_evaluator"]

_RESULT = BrowserCrashInfo(
    crashed=False,
    timed_out=False,
    logs=CrashLogPaths(stderr=[], stdout=[], crashdata=[]),
)


class TestAndroidBrowserEvaluator:
    @pytest.mark.anyio
    async def test_missing_apk_raises(
        self, tmp_path: Path, testcase_file: Path, mocker: MockerFixture
    ) -> None:
        """A missing APK raises before the device or target is touched."""
        target = mocker.patch.object(android_module, "_FxAuditFenixTarget")
        with pytest.raises(FileNotFoundError, match="APK not found"):
            await android_browser_evaluator(
                file_paths={"test.html": testcase_file},
                entry_point="test.html",
                apk=tmp_path / "missing.apk",
            )
        target.assert_not_called()

    @pytest.mark.anyio
    async def test_blocked_pref_raises_before_target(
        self, apk: Path, testcase_file: Path, mocker: MockerFixture
    ) -> None:
        """A blocklisted pref is refused before the target is constructed."""
        mocker.patch.object(
            android_module, "_load_pref_blocklist", return_value=["blocked.pref"]
        )
        target = mocker.patch.object(android_module, "_FxAuditFenixTarget")
        with pytest.raises(ValueError, match=r"blocked.pref"):
            await android_browser_evaluator(
                file_paths={"test.html": testcase_file},
                entry_point="test.html",
                apk=apk,
                prefs={"blocked.pref": True},
            )
        target.assert_not_called()

    @pytest.mark.anyio
    @pytest.mark.parametrize(
        ("serial", "connected"),
        [
            (None, False),
            ("emulator-5554", False),
            ("10.0.0.2:15555", True),
        ],
    )
    async def test_adb_connect_only_for_network_serial(
        self,
        serial: str | None,
        connected: bool,
        apk: Path,
        testcase_file: Path,
        monkeypatch: pytest.MonkeyPatch,
        mocker: MockerFixture,
    ) -> None:
        """Only a host:port ANDROID_SERIAL is adb-connected before the run."""
        if serial is None:
            monkeypatch.delenv("ANDROID_SERIAL", raising=False)
        else:
            monkeypatch.setenv("ANDROID_SERIAL", serial)
        adb = mocker.patch.object(android_module, "ADBWrapper")
        mocker.patch.object(android_module, "_FxAuditFenixTarget")
        mocker.patch.object(android_module, "_replay", return_value=_RESULT)

        await android_browser_evaluator(
            file_paths={"test.html": testcase_file},
            entry_point="test.html",
            apk=apk,
        )

        if connected:
            adb.return_value.call.assert_called_once()
            assert adb.return_value.call.call_args.args[0] == ("connect", serial)
        else:
            adb.return_value.call.assert_not_called()

    @pytest.mark.anyio
    async def test_target_is_wired_and_result_returned(
        self, apk: Path, testcase_file: Path, mocker: MockerFixture
    ) -> None:
        """The target gets the APK, constants, MOZ_LOG and prefs; _replay's
        result is returned."""
        mocker.patch.object(android_module, "ADBWrapper")
        constructor = mocker.patch.object(android_module, "_FxAuditFenixTarget")
        target = constructor.return_value
        target.environ = {}
        target.asset_mgr = MagicMock()
        replay = mocker.patch.object(android_module, "_replay", return_value=_RESULT)

        result = await android_browser_evaluator(
            file_paths={"test.html": testcase_file},
            entry_point="test.html",
            apk=apk,
            timeout=90,
            prefs={"dom.workers.enabled": False},
        )

        assert result is _RESULT
        assert constructor.call_args.kwargs == {
            "binary": apk,
            "launch_timeout": LAUNCH_TIMEOUT,
            "log_limit": 0,
            "memory_limit": 0,
            "report_size_limit": 0,
        }
        assert target.environ["MOZ_LOG"].startswith("console:5")
        assert target.asset_mgr.add.call_args.args[0] == "prefs"
        target.process_assets.assert_called_once()
        assert replay.call_args.args[0] is target
        assert replay.call_args.args[2] == 90

    @pytest.mark.anyio
    @pytest.mark.parametrize("attached", [False, True])
    async def test_setup_failure_cleans_up(
        self, apk: Path, testcase_file: Path, mocker: MockerFixture, attached: bool
    ) -> None:
        """A failure before the run starts, whether attaching to the device or
        preparing assets, removes the testcase copy and any attached target."""
        mocker.patch.object(android_module, "ADBWrapper")
        target = MagicMock()
        if attached:
            target.process_assets.side_effect = RuntimeError("setup failed")
            mocker.patch.object(
                android_module, "_FxAuditFenixTarget", return_value=target
            )
        else:
            mocker.patch.object(
                android_module,
                "_FxAuditFenixTarget",
                side_effect=RuntimeError("setup failed"),
            )
        testcase = MagicMock()
        mocker.patch.object(android_module, "_build_testcase", return_value=testcase)
        replay = mocker.patch.object(android_module, "_replay")
        with pytest.raises(RuntimeError, match="setup failed"):
            await android_browser_evaluator(
                file_paths={"test.html": testcase_file},
                entry_point="test.html",
                apk=apk,
            )
        testcase.cleanup.assert_called_once()
        assert target.cleanup.call_count == int(attached)
        replay.assert_not_called()


def test_launch_failure_becomes_timeout_that_keeps_report(
    mocker: MockerFixture,
) -> None:
    """A FenixTarget launch error is raised as a timeout holding its launch logs,
    and any earlier launch report is cleaned up."""
    target = _FxAuditFenixTarget.__new__(_FxAuditFenixTarget)
    previous_report = MagicMock()
    new_report = MagicMock()
    target.launch_timeout_report = previous_report
    mocker.patch.object(
        FenixTarget, "launch", side_effect=TargetLaunchError("x", new_report)
    )

    with pytest.raises(TargetLaunchTimeout, match="x"):
        target.launch("http://127.0.0.1/test.html")

    previous_report.cleanup.assert_called_once()
    assert target.launch_timeout_report is new_report
