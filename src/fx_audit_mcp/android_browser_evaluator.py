"""Evaluate testcase tool for testing vulnerabilities in Firefox on Android."""

import os
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fxpoppet.adb_wrapper import ADBWrapper
from grizzly.target import TargetLaunchError, TargetLaunchTimeout
from grizzly.target.fenix_target import FenixTarget

from .browser_evaluator import (
    _add_prefs_asset,
    _build_testcase,
    _check_pref_blocklist,
    _load_pref_blocklist,
    _replay,
)
from .models import BrowserCrashInfo

if TYPE_CHECKING:
    from grizzly.common.report import Report


# Bounds `am start -W`, the app launch, not the whole bootstrap. Emulators are
# slow to start an app, so this is well above the desktop Firefox launch timeout.
LAUNCH_TIMEOUT = 120


class _FxAuditFenixTarget(FenixTarget):
    """Fenix target that records the parent PID at launch time."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:  # pragma: no cover
        super().__init__(*args, **kwargs)
        self.parent_pid: int | None = None
        # FenixTarget never raises TargetLaunchTimeout. launch() converts its
        # TargetLaunchError into one, keeping the report here, so _replay's
        # launch-log handling applies to both targets alike.
        self.launch_timeout_report: Report | None = None
        # Set from handle_hang(), as for the desktop target: only a browser
        # still busy at the time limit is a hang.
        self.hang_detected = False

    def handle_hang(
        self, ignore_idle: bool = True, ignore_timeout: bool = False
    ) -> bool:
        was_idle = super().handle_hang(
            ignore_idle=ignore_idle, ignore_timeout=ignore_timeout
        )
        self.hang_detected = not was_idle
        return was_idle

    def launch(self, location: str) -> None:  # pragma: no cover
        """Convert a launch failure into a timeout that keeps its logs, and
        capture the app's PID right after it launches."""
        try:
            super().launch(location)
        except TargetLaunchError as exc:
            if self.launch_timeout_report is not None:
                self.launch_timeout_report.cleanup()
            self.launch_timeout_report = exc.report
            raise TargetLaunchTimeout(str(exc)) from None
        assert self._package is not None
        pids = self._session.get_pid(self._package)
        self.parent_pid = pids[0] if len(pids) == 1 else None


async def android_browser_evaluator(  # pragma: no cover
    file_paths: dict[str, Path],
    entry_point: str,
    apk: Path,
    timeout: int = 60,
    prefs: dict[str, str | int | bool] | None = None,
) -> BrowserCrashInfo:
    """Reproduce a Firefox crash by running an HTML/JS testcase under an
    ASAN-instrumented GeckoView (Fenix) build on an Android device, reporting
    any crash detected.

    The device must already be running and the APK already installed and
    prepared with fxpoppet (``fxpoppet --prep <apk>``). The device is the one
    named by ``ANDROID_SERIAL``, or the only device connected when it is unset.
    A ``host:port`` serial (e.g. a networked emulator) is connected with
    ``adb connect`` first.

    Testcases are served over HTTP through ``adb reverse``.

    The sanitizer options on the device are fixed by fxpoppet, so no ASAN or
    UBSAN options are accepted. ASAN reports are symbolized on the host by
    fxpoppet using llvm-symbolizer, found through ``LLVM_SYMBOLIZER_PATH`` or
    ``PATH``.

    The ``prefs`` argument is merged on top of the prefpicker browser-fuzzing
    template; caller-supplied values override the template.

    When the ``FIREFOX_PREF_BLOCKLIST`` environment variable names a file, the
    generated prefs.js is checked against the blocked pref names it lists (one
    per line); a match raises ValueError before the browser launches. This guard
    cannot be disabled by the caller.

    Ignored-signature matches (loaded from ``ignored_signatures/``) are filtered
    out before this returns.

    Logs are written to a temporary directory. The caller is responsible for
    cleanup.

    Args:
        file_paths: Testcase files, as a mapping of the name each file should
            have in the testcase to its path on disk. Use forward slashes for
            subdirectories (e.g. ``sub/frame.html``). Source files are copied,
            not moved. A name escaping the testcase root raises ValueError; a
            missing source file raises FileNotFoundError.
        entry_point: Filename within ``file_paths`` that the browser loads
            first; must be present in ``file_paths``, and its extension
            controls how the browser dispatches the file.
        apk: Path to the prepared GeckoView (Fenix) APK. It is used to identify
            the package installed on the device. Raises FileNotFoundError if
            it does not exist.
        timeout: Run window in seconds; the browser is closed when it expires.
            Raise it for testcases that need more time to reach the vulnerable
            code. The default is higher than for desktop because emulators are
            slow.
        prefs: Optional custom Firefox prefs to layer on top of the prefpicker
            template.

    Returns:
        BrowserCrashInfo with:
        - crashed: Boolean indicating if the testcase triggered a crash.
        - timed_out: Boolean indicating if the testcase timed out.
        - crashed_parent, crashed_content, crashed_gpu, crashed_rdd,
          crashed_gmp, crashed_socket, crashed_utility: which process type the
          crash was attributed to; None when attribution was unavailable.
        - logs: Paths to the run's stderr/stdout/crashdata log files. The
          ASAN report is ``log_asan.txt`` in crashdata.

    Raises:
        FileNotFoundError: The APK does not exist.
        ValueError: A pref is blocked by FIREFOX_PREF_BLOCKLIST, or a
            testcase file name escapes the testcase root.
        RuntimeError: No device is connected, several are connected without
            ANDROID_SERIAL, or the package is not installed on the device.
        TimeoutError: The app failed to launch, either by timing out or because
            fxpoppet refused (e.g. an unsupported package or one already
            running). The message gives the reason and names the directory
            holding the launch logs.
    """
    if not apk.is_file():
        raise FileNotFoundError(f"APK not found at {apk}")
    _check_pref_blocklist(prefs, _load_pref_blocklist())

    serial = os.environ.get("ANDROID_SERIAL")
    if serial and ":" in serial:
        ADBWrapper().call(("connect", serial), timeout=30)

    testcase = _build_testcase(file_paths, entry_point)
    target: _FxAuditFenixTarget | None = None
    try:
        target = _FxAuditFenixTarget(
            binary=apk,
            launch_timeout=LAUNCH_TIMEOUT,
            log_limit=0,
            memory_limit=0,
            report_size_limit=0,
        )
        # Enable verbose logging
        target.environ["MOZ_LOG"] = "console:5,PageMessages:5,ChildProcessLifecycle:5"
        # Prefs are set on the target profile, not the testcase, as on desktop.
        _add_prefs_asset(target, prefs)
        # Process assets (prefs, etc.) - required for the browser to launch
        target.process_assets()
    except Exception:
        # Attaching to the device or preparing prefs failed. _replay has not
        # taken ownership yet, so release the testcase copy and the target
        # (asset dir, adb reverse mappings) before the error propagates.
        if target is not None:
            target.cleanup()
        testcase.cleanup()
        raise

    return _replay(target, testcase, timeout)
