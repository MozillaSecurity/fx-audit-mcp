"""Tests for felt/evaluator.py.

`felt_browser_evaluator` itself needs a Firefox Enterprise build and the
fork's checkout, so it is `# pragma: no cover`; the decisions it makes that
can be got wrong without one are here.
"""

import inspect
import json
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import get_args, get_type_hints

import pytest
from ffpuppet.helpers import SANDBOX_ENV_VARS
from pytest_mock import MockerFixture

from fx_audit_mcp.browser_evaluator import browser_evaluator
from fx_audit_mcp.crash_logs import _categorize_logs, _extract_crash_pids
from fx_audit_mcp.felt.evaluator import (
    FELT_UI_REMOTE_TYPE_JS,
    OPEN_TESTCASE_IN_FELT_UI_JS,
    _browser_output,
    _child_responsive,
    _default_dlp_wasm,
    _free_port,
    _managed_profile_port_file,
    _reject_blocked_prefs,
    _reject_reserved_prefs,
    _report_settled,
    _require_enterprise_build,
    _sanitizer_env,
    _settle_report,
    _stage,
    _submit_idp_form,
    _terminate_tree,
    _testcase_was_fetched,
    _TestcaseServer,
    _wait_for_crash,
    apply_sandbox_env,
    felt_browser_evaluator,
)
from fx_audit_mcp.sanitizer_options import asan_options_env


class TestApplySandboxEnv:
    def test_disabled_by_default_sets_every_variable(self) -> None:
        env: dict[str, str] = {}
        apply_sandbox_env(env, enable_sandbox=False)
        assert {k: env[k] for k in SANDBOX_ENV_VARS} == dict.fromkeys(
            SANDBOX_ENV_VARS, "1"
        )

    def test_enabled_removes_rather_than_zeroes(self) -> None:
        """Firefox checks by presence, so "0" would disable the sandbox."""
        env = dict.fromkeys(SANDBOX_ENV_VARS, "1")
        apply_sandbox_env(env, enable_sandbox=True)
        assert not [k for k in SANDBOX_ENV_VARS if k in env]

    def test_enabled_clears_an_inherited_variable(self) -> None:
        """The reason both branches write: `env` starts from os.environ.

        A MOZ_DISABLE_*_SANDBOX inherited from the container would otherwise
        unsandbox a run that asked for a sandbox, silently.
        """
        env = {"MOZ_DISABLE_CONTENT_SANDBOX": "1", "HOME": "/home/x"}
        apply_sandbox_env(env, enable_sandbox=True)
        assert "MOZ_DISABLE_CONTENT_SANDBOX" not in env

    def test_disabled_overrides_an_inherited_removal(self) -> None:
        env = {"HOME": "/home/x"}
        apply_sandbox_env(env, enable_sandbox=False)
        assert env["MOZ_DISABLE_CONTENT_SANDBOX"] == "1"

    def test_leaves_unrelated_variables_alone(self) -> None:
        for enable in (True, False):
            env = {"HOME": "/home/x", "MOZ_LOG": "console:5"}
            apply_sandbox_env(env, enable_sandbox=enable)
            assert env["HOME"] == "/home/x"
            assert env["MOZ_LOG"] == "console:5"

    def test_covers_every_process_type_ffpuppet_knows(self) -> None:
        """Imported, not retyped: a list that drifts is a silent regression."""
        env: dict[str, str] = {}
        apply_sandbox_env(env, enable_sandbox=False)
        assert set(env) == set(SANDBOX_ENV_VARS)
        assert len(SANDBOX_ENV_VARS) >= 7


def test_enable_sandbox_matches_browser_evaluator() -> None:
    """Same name, type and default, so a testcase can move between the two."""
    felt = inspect.signature(felt_browser_evaluator).parameters["enable_sandbox"]
    stock = inspect.signature(browser_evaluator).parameters["enable_sandbox"]
    assert felt.default is stock.default is False
    assert felt.annotation == stock.annotation


class TestAsanOptions:
    """The Felt evaluator must take the same ASAN options as browser_evaluator.

    The escalate mode hands the evaluator an `asan_options` mapping, so an
    evaluator that does not accept one cannot run an escalation under an
    enterprise build -- and would fail on the argument, not on the finding.
    """

    def test_the_signature_matches_browser_evaluator(self) -> None:
        """Same name, kind and default on both, so a testcase moves between them."""
        stock = inspect.signature(browser_evaluator).parameters["asan_options"]
        felt = inspect.signature(felt_browser_evaluator).parameters["asan_options"]
        assert felt.default is None
        assert felt.default == stock.default
        assert felt.kind == stock.kind

    def test_options_are_layered_over_the_felt_defaults(self) -> None:
        """The log_path and detect_leaks the Felt run relies on must survive.

        They are what makes a spawned browser's crash land in this run's log
        directory, so an allocator option must not displace them.
        """
        base = "log_path=/tmp/run/log_ffp_asan:detect_leaks=0"
        merged = asan_options_env({"quarantine_size_mb": 0}, base)
        assert merged is not None
        assert set(merged.split(":")) == {
            "log_path=/tmp/run/log_ffp_asan",
            "detect_leaks=0",
            "quarantine_size_mb=0",
        }

    def test_a_rejected_option_cannot_reach_the_felt_environment(self) -> None:
        """log_path is how crashes are found here, so overriding it is refused."""
        with pytest.raises(ValueError, match="not allowed: log_path"):
            asan_options_env({"log_path": "/tmp/elsewhere"}, "detect_leaks=0")


class TestSanitizerEnvironment:
    """Felt must detect the crash classes browser_evaluator detects.

    The environment used to be one hand-written line -- `log_path` and
    `detect_leaks=0` -- leaving every other flag at its runtime default.
    Two of those defaults lose crashes: `handle_abort` is 0, so SIGABRT
    writes no report and a `MOZ_CRASH` or release assertion reads as a clean
    run, and `handle_sigill` is 0. UBSan was not configured at all. Verified
    against the clang 22 runtime: an `abort()` under the old options wrote no
    report file, and wrote a full ABRT report with `handle_abort=true`.
    """

    def _opts(self, env: dict[str, str], name: str) -> dict[str, str]:
        """`A=1:B=2` -> dict, for the one variable named."""
        return dict(
            entry.split("=", 1) for entry in env[name].split(":") if "=" in entry
        )

    def test_a_signal_that_wrote_no_report_now_writes_one(self, tmp_path: Path) -> None:
        """The whole reason for this: SIGABRT and SIGILL must be reported."""
        asan = self._opts(_sanitizer_env(tmp_path, None, None), "ASAN_OPTIONS")
        assert asan["handle_abort"] == "true"
        assert asan["handle_sigill"] == "true"

    def test_ubsan_is_configured_at_all(self, tmp_path: Path) -> None:
        """A UBSan diagnostic went to stderr, where nothing looks for a crash."""
        env = _sanitizer_env(tmp_path, None, None)
        ubsan = self._opts(env, "UBSAN_OPTIONS")
        assert ubsan["print_stacktrace"] == "1"
        assert ubsan["report_error_type"] == "1"

    def test_every_sanitizer_writes_to_the_one_path_the_run_watches(
        self, tmp_path: Path
    ) -> None:
        """One glob finds the reports because one log_path base is shared."""
        env = _sanitizer_env(tmp_path, None, None)
        expected = f"'{tmp_path / 'log_ffp_asan'}'"
        for name in ("ASAN_OPTIONS", "UBSAN_OPTIONS", "TSAN_OPTIONS"):
            assert self._opts(env, name)["log_path"] == expected

    def test_symbolization_stays_on(self, tmp_path: Path) -> None:
        """ffpuppet defaults this off on Linux and symbolizes out of process.

        Nothing here does, and the runtime default is on, so taking its
        default would have swapped symbolized frames for bare addresses.
        """
        assert (
            self._opts(_sanitizer_env(tmp_path, None, None), "ASAN_OPTIONS")[
                "symbolize"
            ]
            == "1"
        )

    def test_caller_options_win_over_the_defaults(self, tmp_path: Path) -> None:
        """Defaults fill in around the caller's options, not over them."""
        env = _sanitizer_env(
            tmp_path,
            {"detect_stack_use_after_return": 0, "quarantine_size_mb": 0},
            {"fast_unwind_on_fatal": 1},
        )
        asan = self._opts(env, "ASAN_OPTIONS")
        assert asan["detect_stack_use_after_return"] == "0"
        assert asan["quarantine_size_mb"] == "0"
        assert self._opts(env, "UBSAN_OPTIONS")["fast_unwind_on_fatal"] == "1"

    def test_a_rejected_option_never_reaches_the_environment(
        self, tmp_path: Path
    ) -> None:
        """log_path is how crashes are found here, so overriding it is refused."""
        with pytest.raises(ValueError, match="not allowed: log_path"):
            _sanitizer_env(tmp_path, {"log_path": "/tmp/elsewhere"}, None)

    def test_only_sanitizer_variables_are_returned(self, tmp_path: Path) -> None:
        """The caller merges this into its own env; it must not carry the rest."""
        env = _sanitizer_env(tmp_path, None, None)
        assert env
        assert all(name.endswith("SAN_OPTIONS") for name in env)

    def test_the_ubsan_signature_matches_browser_evaluator(self) -> None:
        stock = inspect.signature(browser_evaluator).parameters["ubsan_options"]
        felt = inspect.signature(felt_browser_evaluator).parameters["ubsan_options"]
        assert felt.default is None
        assert felt.default == stock.default
        assert felt.kind == stock.kind
        assert felt.annotation == stock.annotation


class TestMarionettePortTimeout:
    """The wait for MarionetteActivePort when no browser ever appears.

    A timeout that names no file sends the caller guessing at log paths under
    /tmp, turning one diagnosable failure into two undiagnosable ones.
    """

    def test_names_the_logs_that_have_content(self, tmp_path: Path) -> None:
        logs = tmp_path / "logs"
        logs.mkdir()
        (logs / "log_stderr.txt").write_text("Not enough cookies!!\n")
        (logs / "log_console.txt").write_text("console output\n")
        (logs / "log_empty.txt").write_text("")

        with pytest.raises(TimeoutError) as exc_info:
            _managed_profile_port_file(tmp_path / "home", 0.01, log_dir=logs)

        message = str(exc_info.value)
        assert str(logs / "log_stderr.txt") in message
        assert str(logs / "log_console.txt") in message
        # An empty file is a dead end, not a lead.
        assert "log_empty.txt" not in message

    def test_says_so_when_nothing_was_written(self, tmp_path: Path) -> None:
        """No logs at all means the UI never started -- a different diagnosis."""
        logs = tmp_path / "logs"
        logs.mkdir()
        with pytest.raises(TimeoutError) as exc_info:
            _managed_profile_port_file(tmp_path / "home", 0.01, log_dir=logs)
        assert "none were written" in str(exc_info.value)

    def test_names_the_paths_it_searched(self, tmp_path: Path) -> None:
        with pytest.raises(TimeoutError) as exc_info:
            _managed_profile_port_file(tmp_path / "home", 0.01)
        message = str(exc_info.value)
        assert "firefoxenterprise" in message
        assert "MarionetteActivePort" in message

    def test_returns_the_port_file_when_it_appears(self, tmp_path: Path) -> None:
        home = tmp_path / "home"
        prof = home / ".mozilla" / "firefoxenterprise" / "enterprise-profile-x"
        prof.mkdir(parents=True)
        (prof / "MarionetteActivePort").write_text("12345")
        got = _managed_profile_port_file(home, 1.0, log_dir=None)
        assert got.read_text() == "12345"


class TestFeltUiAttackerPosition:
    """Loading the testcase where the Felt actors actually are.

    Felt actors register under `Services.felt?.isFeltUI()`, true only in the
    Felt UI process. From the spawned browser `getActor("FeltProcess")` raises
    NotFoundError, so a clean result there says nothing about the fork's actor
    surface.
    """

    def test_default_is_the_spawned_browser(self) -> None:
        """The new position is opt-in; most targets want ordinary browsing."""
        param = inspect.signature(felt_browser_evaluator).parameters["attacker_process"]
        assert param.default == "spawned"

    def test_only_the_two_positions_are_accepted(self) -> None:
        # get_type_hints, not the raw annotation: the module uses
        # `from __future__ import annotations`, so annotations are strings.
        hints = get_type_hints(felt_browser_evaluator)
        assert get_args(hints["attacker_process"]) == ("spawned", "felt_ui")

    def test_loads_the_portal_browser_not_the_signin_browser(self) -> None:
        """`#browser` holds the console sign-in document; replacing it ends
        the session this tool just established."""
        assert 'getElementById("portal-browser")' in OPEN_TESTCASE_IN_FELT_UI_JS
        assert 'getElementById("browser")' not in OPEN_TESTCASE_IN_FELT_UI_JS

    def test_mirrors_the_production_captive_portal_load(self) -> None:
        """This is CaptivePortal.showOverlay's load, not a harness invention.

        It must use fixupAndLoadURIString with a null principal carrying the
        private browsing id -- without the id the origin attributes do not
        match the docshell and the document does not land in the process a
        real portal page lands in.
        """
        assert "fixupAndLoadURIString" in OPEN_TESTCASE_IN_FELT_UI_JS
        assert "createNullPrincipal" in OPEN_TESTCASE_IN_FELT_UI_JS
        assert "privateBrowsingId" in OPEN_TESTCASE_IN_FELT_UI_JS

    def test_reads_the_id_from_the_fork_rather_than_hardcoding_it(self) -> None:
        """A hardcoded 1 would silently diverge if the fork changed it."""
        assert "FeltCommon.PRIVATE_BROWSING_ID" in OPEN_TESTCASE_IN_FELT_UI_JS
        assert "privateBrowsingId: 1" not in OPEN_TESTCASE_IN_FELT_UI_JS

    def test_does_not_assume_gbrowser(self) -> None:
        """felt.xhtml has no gBrowser -- that is why this is a separate script."""
        assert "gBrowser" not in OPEN_TESTCASE_IN_FELT_UI_JS
        assert "gBrowser" not in FELT_UI_REMOTE_TYPE_JS

    def test_the_probe_reports_where_the_document_landed(self) -> None:
        """remote_type is how a run proves it was web content, not an assumption."""
        assert "remoteType" in FELT_UI_REMOTE_TYPE_JS
        assert "portal-browser" in FELT_UI_REMOTE_TYPE_JS


class TestFeltUiWindowSurvival:
    """The two bugs that made attacker_process="felt_ui" fail 258/258.

    Both are about the Felt UI session still being usable after sign-in:
    the window has to still exist, and Marionette has to still be pointed at
    its chrome document.
    """

    def test_keep_window_pref_is_in_the_felt_ui_profile_writer(self) -> None:
        """It must be in the UI's own user.js, not the `prefs` parameter.

        `prefs` travels through the console's config response, which only the
        *spawned* browser fetches -- several runs tried that and reported it
        did not reach the Felt parent.
        """
        src = inspect.getsource(felt_browser_evaluator)
        assert "enterprise.felt_tests.should_not_close_window" in src
        marker = src.index("enterprise.felt_tests.should_not_close_window")
        # It belongs to the user.js write, alongside the Felt UI's own port.
        assert "marionette.port" in src[marker : marker + 400]

    def test_idp_form_restores_chrome_context(self) -> None:
        """_submit_idp_form switches to content and must switch back.

        The portal load reads `#portal-browser` off the chrome document, so a
        session left in content context finds nothing. Checked on both paths,
        which is why the restore is in a `finally`.
        """
        src = inspect.getsource(_submit_idp_form)
        assert 'set_context("content")' in src
        assert 'set_context("chrome")' in src
        assert "finally:" in src
        # The restore must come after the content switch, not before it.
        assert src.index('set_context("content")') < src.index("finally:")


class TestCrashDetection:
    """ASAN reports were invisible to the result, so no run ever reported one.

    ASAN appends `.<pid>` to its log_path, and the glob required `.txt`, so
    the reports sat in a directory the evaluator had declared empty.
    """

    def test_asan_report_without_txt_suffix_is_crashdata(self, tmp_path: Path) -> None:
        """ASAN appends `.<pid>` to log_path, so the file is not a .txt."""
        (tmp_path / "log_stderr.txt").write_text("x")
        (tmp_path / "log_ffp_asan.15924").write_text(
            "==15924==ERROR: AddressSanitizer: heap-use-after-free\n"
        )
        logs = _categorize_logs(tmp_path)
        assert [Path(p).name for p in logs.crashdata] == ["log_ffp_asan.15924"]
        assert _extract_crash_pids(logs.crashdata) == [15924]

    def test_the_named_buckets_still_win(self, tmp_path: Path) -> None:
        """Widening the glob must not pull stderr/stdout into crashdata."""
        for n in ("log_stderr.txt", "log_stdout.txt", "log_stdout_requests.txt"):
            (tmp_path / n).write_text("x")
        logs = _categorize_logs(tmp_path)
        assert not logs.crashdata
        assert len(logs.stderr) == 1 and len(logs.stdout) == 2

    def test_directories_are_skipped(self, tmp_path: Path) -> None:
        """The glob is no longer extension-anchored, so it can match a dir."""
        (tmp_path / "log_profile").mkdir()
        logs = _categorize_logs(tmp_path)
        assert not (logs.crashdata or logs.stderr or logs.stdout)


class TestFeltUiPrefs:
    """Caller prefs reached only the spawned browser, never the Felt UI.

    They travel in the console's config response, which this process does not
    fetch -- so `fuzzing.enabled` was silently inert under
    attacker_process="felt_ui" and `FuzzingFunctions` was undefined in the
    document that mode exists to create, while the result still read
    crashed:false / timed_out:false.
    """

    def test_caller_prefs_are_written_to_the_felt_ui_profile(self) -> None:
        src = inspect.getsource(felt_browser_evaluator)
        assert "extra_user_prefs" in src
        # Must be JSON-encoded: `True` is not a valid pref literal, `true` is.
        assert "json.dumps(value)" in src
        marker = src.index("extra_user_prefs")
        assert "user.js" in src[marker : marker + 900]

    def test_pref_values_render_as_js_literals(self) -> None:
        rendered = "".join(
            f"user_pref({json.dumps(k)}, {json.dumps(v)});\n"
            for k, v in {"fuzzing.enabled": True, "a.b": "s", "n": 3}.items()
        )
        assert 'user_pref("fuzzing.enabled", true);' in rendered
        assert 'user_pref("a.b", "s");' in rendered
        assert 'user_pref("n", 3);' in rendered
        assert "True" not in rendered


class TestTestcaseWasFetched:
    """The replacement for `loaded_uri`, which had a zero true-negative rate.

    `loaded_uri` sampled `selectedBrowser.currentURI` just after the load was
    started, so it raced navigation and read `about:blank` for entry points
    the server had served with a 200. The request log replacing it is read
    after the fact and cannot race.
    """

    _LOG = (
        '15:18:04 127.0.0.1 "GET /testcase.html HTTP/1.1" 200 -\n'
        '15:18:05 127.0.0.1 "GET /favicon.ico HTTP/1.1" 404 -\n'
    )

    def test_entry_point_served(self, tmp_path: Path) -> None:
        log = tmp_path / "requests.txt"
        log.write_text(self._LOG)
        assert _testcase_was_fetched(log, "testcase.html") is True

    def test_leading_slash_tolerated(self, tmp_path: Path) -> None:
        log = tmp_path / "requests.txt"
        log.write_text(self._LOG)
        assert _testcase_was_fetched(log, "/testcase.html") is True

    def test_not_served_is_false(self, tmp_path: Path) -> None:
        log = tmp_path / "requests.txt"
        log.write_text(self._LOG)
        assert _testcase_was_fetched(log, "other.html") is False

    def test_non_200_is_false(self, tmp_path: Path) -> None:
        """A 404 for the entry point is not a load."""
        log = tmp_path / "requests.txt"
        log.write_text('15:18:05 127.0.0.1 "GET /gone.html HTTP/1.1" 404 -\n')
        assert _testcase_was_fetched(log, "gone.html") is False

    def test_missing_log_is_false_not_an_error(self, tmp_path: Path) -> None:
        """A crashed run can leave no log; that must not lose the result."""
        assert _testcase_was_fetched(tmp_path / "absent.txt", "testcase.html") is False

    def test_subdirectory_entry_point(self, tmp_path: Path) -> None:
        log = tmp_path / "requests.txt"
        log.write_text('15:18:04 127.0.0.1 "GET /sub/frame.html HTTP/1.1" 200 -\n')
        assert _testcase_was_fetched(log, "sub/frame.html") is True


class TestTestcaseFetchedIsPerLine:
    """Regressions the first version of these tests could not see.

    Proved vacuous by mutation: replacing the per-line scan with a whole-text
    one, and dropping ` HTTP` from the match, both left the suite green.
    """

    _LOG = (
        '15:18:04 127.0.0.1 "GET /testcase.html HTTP/1.1" 200 -\n'
        '15:18:05 127.0.0.1 "GET /favicon.ico HTTP/1.1" 404 -\n'
    )

    def test_404_path_in_a_log_that_also_has_a_200(self, tmp_path: Path) -> None:
        """The status must be the one on the entry point's own line."""
        log = tmp_path / "r.txt"
        log.write_text(self._LOG)
        assert _testcase_was_fetched(log, "favicon.ico") is False

    def test_entry_point_is_not_a_prefix_match(self, tmp_path: Path) -> None:
        log = tmp_path / "r.txt"
        log.write_text('15:18:04 127.0.0.1 "GET /testcase.html.bak HTTP/1.1" 200 -\n')
        assert _testcase_was_fetched(log, "testcase.html") is False

    def test_percent_encoded_name_still_matches(self, tmp_path: Path) -> None:
        """A name the browser had to encode is still the name we asked for.

        Plain substring matching reported these as unserved -- reintroducing
        the false negative this whole field exists to remove.
        """
        log = tmp_path / "r.txt"
        log.write_text('15:18:04 127.0.0.1 "GET /my%20test.html HTTP/1.1" 200 -\n')
        assert _testcase_was_fetched(log, "my test.html") is True

    def test_200_inside_the_path_is_not_a_status(self, tmp_path: Path) -> None:
        log = tmp_path / "r.txt"
        log.write_text('15:18:04 127.0.0.1 "GET /t.html?x= 200 y HTTP/1.1" 404 -\n')
        assert _testcase_was_fetched(log, "t.html") is False

    def test_query_string_ignored(self, tmp_path: Path) -> None:
        log = tmp_path / "r.txt"
        log.write_text('15:18:04 127.0.0.1 "GET /t.html?a=1 HTTP/1.1" 200 -\n')
        assert _testcase_was_fetched(log, "t.html") is True

    def test_head_is_not_a_fetch(self, tmp_path: Path) -> None:
        log = tmp_path / "r.txt"
        log.write_text('15:18:04 127.0.0.1 "HEAD /t.html HTTP/1.1" 200 -\n')
        assert _testcase_was_fetched(log, "t.html") is False


class TestRequireEnterpriseBuild:
    """The mirror of browser_evaluator's guard, refusing a stock build.

    This tool is registered unconditionally, so an agent on a
    mozilla-central checkout can reach it; the failure it would otherwise
    get is a sign-in form that never appears.
    """

    def _binary(self, tmp_path: Path, ini: str | None) -> Path:
        binary = tmp_path / "firefox"
        binary.write_text("")
        if ini is not None:
            (tmp_path / "application.ini").write_text(ini, encoding="utf-8")
        return binary

    def test_an_enterprise_build_is_allowed(self, tmp_path: Path) -> None:
        _require_enterprise_build(
            self._binary(tmp_path, "[App]\nName=FirefoxEnterprise\n")
        )

    def test_a_stock_build_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(RuntimeError, match="not a Firefox Enterprise build"):
            _require_enterprise_build(self._binary(tmp_path, "[App]\nName=Firefox\n"))

    def test_the_refusal_names_browser_evaluator(self, tmp_path: Path) -> None:
        """The caller needs to be told which tool to use instead."""
        with pytest.raises(RuntimeError, match="browser_evaluator"):
            _require_enterprise_build(self._binary(tmp_path, "[App]\nName=Firefox\n"))

    def test_no_application_ini_is_allowed_through(self, tmp_path: Path) -> None:
        """An unpackaged build cannot be classified, so do not guess."""
        _require_enterprise_build(self._binary(tmp_path, None))

    def test_the_name_must_match_the_whole_line(self, tmp_path: Path) -> None:
        """`Name=FirefoxEnterpriseNightly` is not this build."""
        with pytest.raises(RuntimeError):
            _require_enterprise_build(
                self._binary(tmp_path, "[App]\nName=FirefoxEnterpriseNightly\n")
            )


class TestRejectBlockedPrefs:
    """Prefs ride the console's config response, so prefs.js is never written.

    Without a direct check, a pref `browser_evaluator` refuses could be set
    through this tool instead, and the finding built on it would only die
    later at verification.
    """

    def test_no_prefs_is_accepted(self) -> None:
        _reject_blocked_prefs(None)
        _reject_blocked_prefs({})

    def test_an_unlisted_pref_is_accepted(self) -> None:
        _reject_blocked_prefs({"fuzzing.enabled": True})

    def test_a_blocked_pref_is_refused_and_named(self, mocker: MockerFixture) -> None:
        mocker.patch(
            "fx_audit_mcp.browser_evaluator._load_pref_blocklist",
            return_value=["security.sandbox.content.level"],
        )
        with pytest.raises(ValueError, match=r"security\.sandbox\.content\.level"):
            _reject_blocked_prefs({"security.sandbox.content.level": 0})

    def test_every_blocked_name_is_reported(self, mocker: MockerFixture) -> None:
        """One message naming all of them beats discovering them one at a time."""
        mocker.patch(
            "fx_audit_mcp.browser_evaluator._load_pref_blocklist",
            return_value=["a.pref", "b.pref"],
        )
        with pytest.raises(ValueError) as exc:
            _reject_blocked_prefs({"a.pref": 1, "b.pref": 2, "ok.pref": 3})
        assert "a.pref" in str(exc.value)
        assert "b.pref" in str(exc.value)
        assert "ok.pref" not in str(exc.value)


class TestBrowserOutput:
    """The spawned browser's output is on the *Felt UI's* stdout, re-emitted.

    Felt launches that browser and reads its pipes, so log_stderr.txt is
    legitimately empty and a caller looking there concludes the page never
    ran.
    """

    def test_felt_browser_lines_are_extracted_with_their_pid(
        self, tmp_path: Path
    ) -> None:
        src = tmp_path / "log_stdout.txt"
        src.write_text(
            "noise before\n"
            'FeltBrowser: "[4321]: hello from the page"\n'
            "unrelated line\n",
            encoding="utf-8",
        )
        dest = _browser_output(src, tmp_path / "out.txt")
        assert dest is not None
        assert dest.read_text(encoding="utf-8") == "[pid=4321] hello from the page\n"

    def test_feltprocess_variants_also_match(self, tmp_path: Path) -> None:
        src = tmp_path / "log_stdout.txt"
        src.write_text('FeltProcessParent: "[7]: spawned"\n', encoding="utf-8")
        dest = _browser_output(src, tmp_path / "out.txt")
        assert dest is not None
        assert "[pid=7] spawned" in dest.read_text(encoding="utf-8")

    def test_nothing_to_extract_returns_none(self, tmp_path: Path) -> None:
        """An empty result must not leave an empty file for a caller to read."""
        src = tmp_path / "log_stdout.txt"
        src.write_text("only unrelated output\n", encoding="utf-8")
        assert _browser_output(src, tmp_path / "out.txt") is None
        assert not (tmp_path / "out.txt").exists()

    def test_a_missing_stdout_log_returns_none(self, tmp_path: Path) -> None:
        assert _browser_output(tmp_path / "absent.txt", tmp_path / "out.txt") is None


class TestDefaultDlpWasm:
    def test_the_forks_double_is_found_when_present(self, tmp_path: Path) -> None:
        wasm = (
            tmp_path
            / "toolkit"
            / "components"
            / "contentanalysis"
            / "tests"
            / "xpcshell"
            / "content_analysis_wasm.wasm"
        )
        wasm.parent.mkdir(parents=True)
        wasm.write_bytes(b"\0asm")
        assert _default_dlp_wasm(tmp_path) == wasm

    def test_a_checkout_without_it_yields_none(self, tmp_path: Path) -> None:
        """A run unrelated to content analysis must not fail over this."""
        assert _default_dlp_wasm(tmp_path) is None


class TestFreePort:
    def test_it_returns_a_port_nothing_is_listening_on(self) -> None:
        port = _free_port()
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", port))  # free, so this must succeed

    def test_an_occupied_port_is_skipped(self) -> None:
        """Two concurrent runs must not pick the same port."""
        first = _free_port()
        with socket.socket() as held:
            held.bind(("127.0.0.1", first))
            assert _free_port(start=first) != first


class TestWaitForCrash:
    class _Proc:
        def __init__(self, codes: list[int | None]) -> None:
            self._codes = codes

        def poll(self) -> int | None:
            return self._codes.pop(0) if self._codes else 0

    def test_an_existing_report_is_not_a_timeout(self, tmp_path: Path) -> None:
        (tmp_path / "log_ffp_asan.123").write_text("ERROR: AddressSanitizer")
        assert _wait_for_crash(tmp_path, self._Proc([None]), timeout=5) is False

    def test_an_exit_without_a_report_is_a_timeout(self, tmp_path: Path) -> None:
        """`timed_out` is browser_evaluator's sense: no report inside the window."""
        assert _wait_for_crash(tmp_path, self._Proc([0]), timeout=5) is True

    def test_a_report_written_on_the_way_out_is_seen(self, tmp_path: Path) -> None:
        proc = self._Proc([0])
        (tmp_path / "log_ffp_asan.9").write_text("ERROR: AddressSanitizer")
        assert _wait_for_crash(tmp_path, proc, timeout=5) is False

    def test_the_deadline_expires(self, tmp_path: Path) -> None:
        assert _wait_for_crash(tmp_path, self._Proc([None] * 50), timeout=0) is True


class TestSettleReport:
    """A report file exists from the first byte, not the last.

    `_wait_for_crash` returned the moment the file appeared and the caller
    went straight on to close the session and signal the tree, so a report
    the sanitizer was still writing could be cut off mid-stack -- and a
    truncated report still parses, so it is read as the crash.
    """

    # Opens the report, writes a prefix, waits for a go-file, writes the
    # rest, closes. Stands in for the sanitizer still holding its log_path.
    WRITER = (
        "import pathlib, sys, time\n"
        "report = pathlib.Path(sys.argv[1])\n"
        "go = pathlib.Path(sys.argv[2])\n"
        "fh = report.open('w')\n"
        "fh.write('==1==ERROR: AddressSanitizer: SEGV\\n')\n"
        "fh.flush()\n"
        "pathlib.Path(sys.argv[3]).write_text('1')\n"
        "while not go.is_file():\n"
        "    time.sleep(0.05)\n"
        "fh.write('SUMMARY: AddressSanitizer: SEGV\\n')\n"
        "fh.close()\n"
    )

    def test_no_report_is_not_waited_for(self, tmp_path: Path) -> None:
        """The ordinary clean run must not pay for this."""
        started = time.time()
        assert _settle_report(tmp_path, timeout=30) is True
        assert time.time() - started < 1

    def test_a_closed_report_returns_at_once(self, tmp_path: Path) -> None:
        (tmp_path / "log_ffp_asan.1").write_text("==1==ERROR: AddressSanitizer\n")
        started = time.time()
        assert _settle_report(tmp_path, timeout=30) is True
        assert time.time() - started < 1

    def test_an_open_report_is_waited_for(self, tmp_path: Path) -> None:
        """The whole point: do not return while the writer still holds it."""
        report = tmp_path / "log_ffp_asan.2"
        go = tmp_path / "go"
        ready = tmp_path / "ready"
        writer = tmp_path / "writer.py"
        writer.write_text(self.WRITER)
        proc = subprocess.Popen(  # pylint: disable=consider-using-with
            [sys.executable, str(writer), str(report), str(go), str(ready)]
        )
        try:
            deadline = time.time() + 10
            while not ready.is_file() and time.time() < deadline:
                time.sleep(0.05)
            assert ready.is_file(), "writer never started"
            # Held open: the wait must expire rather than report success.
            assert _settle_report(tmp_path, timeout=1) is False
            assert "SUMMARY" not in report.read_text()

            go.write_text("1")
            # Released: the wait ends, and the report is whole.
            assert _settle_report(tmp_path, timeout=10) is True
            assert "SUMMARY" in report.read_text()
        finally:
            go.write_text("1")
            proc.wait(timeout=10)

    def test_an_expired_wait_is_reported_to_the_caller(
        self, tmp_path: Path, mocker: MockerFixture
    ) -> None:
        """A wait that hit its bound has to be recordable, not swallowed."""
        mocker.patch("fx_audit_mcp.felt.evaluator._settle_report", return_value=False)
        (tmp_path / "log_ffp_asan.4").write_text("==4==ERROR: AddressSanitizer\n")
        seen: list[bool] = []

        class _Proc:
            def poll(self) -> int | None:
                return None

        assert _wait_for_crash(
            tmp_path, _Proc(), timeout=5, on_settled=seen.append
        ) is (False)
        assert seen == [False]

    def test_the_record_distinguishes_no_report_from_a_good_wait(
        self, tmp_path: Path
    ) -> None:
        """None is "nothing to wait for", not "the wait went fine"."""
        assert _report_settled(tmp_path, []) is None
        (tmp_path / "log_ffp_asan.5").write_text("==5==ERROR: AddressSanitizer\n")
        assert _report_settled(tmp_path, [True, True]) is True
        assert _report_settled(tmp_path, [True, False]) is False

    def test_wait_for_crash_does_not_return_on_a_half_written_report(
        self, tmp_path: Path, mocker: MockerFixture
    ) -> None:
        """The caller tears the browser down on this return, so it must wait."""
        settle = mocker.patch(
            "fx_audit_mcp.felt.evaluator._settle_report", return_value=True
        )
        (tmp_path / "log_ffp_asan.3").write_text("==3==ERROR: AddressSanitizer\n")

        class _Proc:
            def poll(self) -> int | None:
                return None

        assert _wait_for_crash(tmp_path, _Proc(), timeout=5) is False
        settle.assert_called_once_with(tmp_path)


class TestReservedPrefs:
    """`marionette.port` is how the harness reaches the Felt UI it launched.

    Caller prefs are appended to the profile's user.js after the harness's
    own line, so a caller-supplied port wins: Firefox listens where the
    caller said and the connect() to the chosen port times out, reported as
    a session that could not be established.
    """

    def test_nothing_supplied_is_fine(self) -> None:
        _reject_reserved_prefs(None)
        _reject_reserved_prefs({})

    def test_an_ordinary_pref_is_accepted(self) -> None:
        _reject_reserved_prefs({"fuzzing.enabled": True})

    def test_the_marionette_port_is_refused_and_named(self) -> None:
        with pytest.raises(ValueError, match=r"marionette\.port"):
            _reject_reserved_prefs({"marionette.port": 2829})


class TestChildResponsive:
    class _M:
        def __init__(self, answer: object, raises: bool = False) -> None:
            self._answer, self._raises = answer, raises

        def execute_script(self, *_a: object, **_k: object) -> object:
            if self._raises:
                raise RuntimeError("no such window")
            return self._answer

    def test_a_browser_that_answers_is_not_hung(self) -> None:
        assert _child_responsive(self._M({"value": 2})) is True

    def test_a_bare_value_is_accepted(self) -> None:
        assert _child_responsive(self._M(2)) is True

    def test_a_wrong_answer_is_not_responsive(self) -> None:
        assert _child_responsive(self._M({"value": 99})) is False

    def test_an_error_is_not_responsive(self) -> None:
        """A timer alone cannot tell a hang from a testcase that just ran."""
        assert _child_responsive(self._M(None, raises=True)) is False


class TestTestcaseServer:
    """Served over HTTP, not file://, and the request log is the proof it ran.

    A file:// document is same-origin with other local files and lands in
    the `file` remote type instead of a web content process, which is the
    wrong security context for every question this tool answers.
    """

    def test_it_serves_the_testcase_and_logs_the_fetch(self, tmp_path: Path) -> None:
        root = tmp_path / "tc"
        root.mkdir()
        (root / "index.html").write_text("<html>hi</html>", encoding="utf-8")
        log = tmp_path / "requests.txt"
        server = _TestcaseServer(root, log)
        try:
            url = server.url_for("index.html")
            assert url.startswith("http://127.0.0.1:")
            with urllib.request.urlopen(url, timeout=10) as resp:
                assert resp.read() == b"<html>hi</html>"
        finally:
            server.stop()
        assert "index.html" in log.read_text(encoding="utf-8")

    def test_stop_is_safe_to_call_twice(self, tmp_path: Path) -> None:
        root = tmp_path / "tc"
        root.mkdir()
        server = _TestcaseServer(root, tmp_path / "requests.txt")
        server.stop()
        server.stop()


class TestSubmitIdpForm:
    """The form lives in the Felt UI's content frame, so this switches context.

    Leaving the session in content context breaks everything chrome that
    runs afterwards -- the portal load reads `#portal-browser` off the
    *chrome* document -- so the switch is restored on both paths.
    """

    class _M:
        def __init__(self, results: list[object]) -> None:
            self._results = results
            self.contexts: list[str] = []

        def set_context(self, context: str) -> None:
            self.contexts.append(context)

        def execute_script(self, *_a: object, **_k: object) -> object:
            return self._results.pop(0) if self._results else {"ok": False}

    def test_it_returns_once_the_form_reports_ok(self) -> None:
        m = self._M([{"value": {"ok": True}}])
        _submit_idp_form(m, timeout_s=5)
        assert m.contexts == ["content", "chrome"]

    def test_a_bare_result_is_accepted(self) -> None:
        m = self._M([{"ok": True}])
        _submit_idp_form(m, timeout_s=5)
        assert m.contexts == ["content", "chrome"]

    def test_chrome_context_is_restored_even_when_it_never_renders(self) -> None:
        """This is what the 'no #portal-browser' failures came from."""
        m = self._M([])
        with pytest.raises(RuntimeError, match="never rendered"):
            _submit_idp_form(m, timeout_s=0)
        assert m.contexts == ["content", "chrome"]

    def test_the_failure_names_the_log_line_to_look_for(self) -> None:
        m = self._M([])
        with pytest.raises(RuntimeError, match="SSO login timed out"):
            _submit_idp_form(m, timeout_s=0)


class TestFreePortExhaustion:
    def test_it_raises_when_the_whole_range_is_taken(
        self, mocker: MockerFixture
    ) -> None:
        """Better a named error than silently returning a port in use."""
        sock = mocker.MagicMock()
        sock.__enter__.return_value.bind.side_effect = OSError("in use")
        mocker.patch("socket.socket", return_value=sock)
        with pytest.raises(RuntimeError, match="no free port in"):
            _free_port(start=20000)


class TestSubmitIdpFormRetries:
    class _M:
        def __init__(self, results: list[object]) -> None:
            self._results = results
            self.contexts: list[str] = []

        def set_context(self, context: str) -> None:
            self.contexts.append(context)

        def execute_script(self, *_a: object, **_k: object) -> object:
            return self._results.pop(0) if self._results else {"ok": False}

    def test_it_waits_for_a_form_that_renders_late(self, mocker: MockerFixture) -> None:
        """The form appears only once the SSO round-trip completes."""
        mocker.patch("time.sleep")
        m = self._M([{"ok": False}, {"ok": False}, {"value": {"ok": True}}])
        _submit_idp_form(m, timeout_s=30)
        assert m.contexts == ["content", "chrome"]

    def test_the_last_seen_result_is_reported_on_failure(
        self, mocker: MockerFixture
    ) -> None:
        """What the page did say is the only clue to why it never rendered."""
        mocker.patch("time.sleep")

        class _Stuck:
            def set_context(self, context: str) -> None:
                pass

            def execute_script(self, *_a: object, **_k: object) -> object:
                return {"ok": False, "why": "no form element"}

        with pytest.raises(RuntimeError, match="no form element"):
            _submit_idp_form(_Stuck(), timeout_s=0.01)


class TestWaitForCrashPolling:
    def test_a_report_appearing_mid_wait_ends_it(
        self, tmp_path: Path, mocker: MockerFixture
    ) -> None:
        """The loop polls, so a report written after it starts must be seen."""

        class _Proc:
            def poll(self) -> int | None:
                # Implicitly None: still running, but the report just landed.
                (tmp_path / "log_ffp_asan.5").write_text("ERROR: AddressSanitizer")

        mocker.patch("time.sleep")
        assert _wait_for_crash(tmp_path, _Proc(), timeout=30) is False


class TestStage:
    """`file_paths` keys are attacker-shaped, so staging must contain them.

    `testcase_dir / name` honours an absolute name and resolves `..`, so an
    unchecked key writes anywhere this process can. `browser_evaluator` gets
    the same rule for free from grizzly's `add_from_file`.
    """

    def _dirs(self, tmp_path: Path) -> tuple[Path, Path]:
        tc = tmp_path / "work" / "testcase"
        tc.mkdir(parents=True)
        src = tmp_path / "payload.txt"
        src.write_text("PAYLOAD", encoding="utf-8")
        return tc, src

    def test_an_ordinary_name_is_staged(self, tmp_path: Path) -> None:
        tc, src = self._dirs(tmp_path)
        assert _stage(tc, "index.html", src).relative_to(tc) == Path("index.html")

    def test_a_subdirectory_is_created(self, tmp_path: Path) -> None:
        tc, src = self._dirs(tmp_path)
        assert _stage(tc, "sub/a.js", src).relative_to(tc) == Path("sub/a.js")

    def test_an_absolute_name_is_made_relative(self, tmp_path: Path) -> None:
        """Same as grizzly: the leading separator is stripped, not honoured."""
        tc, src = self._dirs(tmp_path)
        assert _stage(tc, "/tmp/pwned.html", src).relative_to(tc) == Path(
            "tmp/pwned.html"
        )
        assert not Path("/tmp/pwned.html").exists()

    @pytest.mark.parametrize(
        "name", ["../escaped.html", "a/../../escaped.html", "..\\escaped.html"]
    )
    def test_traversal_is_refused(self, tmp_path: Path, name: str) -> None:
        """Backslashes too: a Windows-shaped name must not mean something
        different here."""
        tc, src = self._dirs(tmp_path)
        with pytest.raises(ValueError, match="file_paths key"):
            _stage(tc, name, src)
        assert not (tc.parent / "escaped.html").exists()

    def test_the_refusal_names_the_key(self, tmp_path: Path) -> None:
        tc, src = self._dirs(tmp_path)
        with pytest.raises(ValueError, match=r"\.\./escaped\.html"):
            _stage(tc, "../escaped.html", src)

    def test_containment_is_checked_even_if_normalisation_lets_one_through(
        self, tmp_path: Path, mocker: MockerFixture
    ) -> None:
        """The second layer does not depend on grizzly's rule staying as it is."""
        tc, src = self._dirs(tmp_path)
        mocker.patch(
            "grizzly.common.storage.TestCase.sanitize_path",
            return_value="../slipped.html",
        )
        with pytest.raises(ValueError, match="outside the testcase directory"):
            _stage(tc, "innocent.html", src)
        assert not (tc.parent / "slipped.html").exists()


class TestTerminateTree:
    """`xvfb-run` is a wrapper, so signalling it alone leaks what it started."""

    def _proc(self, mocker: MockerFixture, alive_after_term: bool = False) -> object:
        proc = mocker.MagicMock()
        proc.pid = 4242
        proc.poll.return_value = None if alive_after_term else 0
        return proc

    def test_the_group_is_signalled_on_linux(self, mocker: MockerFixture) -> None:
        mocker.patch("sys.platform", "linux")
        mocker.patch("os.getpgid", return_value=4242)
        killpg = mocker.patch("os.killpg")
        _terminate_tree(self._proc(mocker))
        assert killpg.call_args_list[0].args == (4242, signal.SIGTERM)

    def test_a_survivor_is_killed(self, mocker: MockerFixture) -> None:
        """Firefox ignoring SIGTERM must not keep an X server alive."""
        mocker.patch("sys.platform", "linux")
        killpg = mocker.patch("os.killpg")
        _terminate_tree(self._proc(mocker, alive_after_term=True))
        sent = [c.args[1] for c in killpg.call_args_list]
        assert sent[0] == signal.SIGTERM
        assert sent[-1] == signal.SIGKILL

    def test_a_child_outliving_the_wrapper_is_still_killed(
        self, mocker: MockerFixture
    ) -> None:
        """The case `proc.poll()` could not see.

        `xvfb-run` exits on SIGTERM, so the wrapper reports a clean status
        while the browser it started ignores the signal and survives.
        Escalation must follow the group, not the wrapper.
        """
        mocker.patch("sys.platform", "linux")
        killpg = mocker.patch("os.killpg")
        proc = self._proc(mocker)
        proc.poll.return_value = 0  # the wrapper is gone
        _terminate_tree(proc)
        assert signal.SIGKILL in [c.args[1] for c in killpg.call_args_list]

    def test_an_empty_group_is_not_escalated_to(self, mocker: MockerFixture) -> None:
        """Nothing left means no SIGKILL."""
        mocker.patch("sys.platform", "linux")

        def killpg(_pgid: int, sig: int) -> None:
            if sig == 0:
                raise ProcessLookupError

        kp = mocker.patch("os.killpg", side_effect=killpg)
        _terminate_tree(self._proc(mocker))
        assert signal.SIGKILL not in [c.args[1] for c in kp.call_args_list]

    def test_off_linux_the_process_is_signalled_directly(
        self, mocker: MockerFixture
    ) -> None:
        """No xvfb-run wrapper there, so there is no group to signal."""
        mocker.patch("sys.platform", "darwin")
        killpg = mocker.patch("os.killpg")
        proc = self._proc(mocker)
        _terminate_tree(proc)
        killpg.assert_not_called()
        proc.send_signal.assert_called_once_with(signal.SIGTERM)

    def test_a_group_that_is_already_gone_is_not_an_error(
        self, mocker: MockerFixture
    ) -> None:
        mocker.patch("sys.platform", "linux")
        mocker.patch("os.getpgid", side_effect=ProcessLookupError)
        _terminate_tree(self._proc(mocker))


class TestConsoleLogIsNotCrashData:
    """`log_console.txt` is written on every run, so it cannot mean "crashed".

    The categoriser filed anything not named stderr/stdout as crash data. The
    Felt console writes `log_console.txt` during startup, so `crashdata` was
    non-empty on every run and a `bool(crashdata)` crash flag was true even
    when nothing had crashed.
    """

    def test_the_console_log_is_classified_as_stderr(self, tmp_path: Path) -> None:
        (tmp_path / "log_console.txt").write_text("console output\n")
        logs = _categorize_logs(tmp_path)
        assert [Path(p).name for p in logs.stderr] == ["log_console.txt"]
        assert not logs.crashdata

    def test_a_clean_run_with_console_output_has_no_crash_data(
        self, tmp_path: Path
    ) -> None:
        """The exact shape of a normally completed Felt run."""
        (tmp_path / "log_console.txt").write_text("startup\nshutdown\n")
        (tmp_path / "log_stdout_requests.txt").write_text("GET /t.html 200\n")
        (tmp_path / "log_stdout_session.txt").write_text("testcase_fetched=1\n")
        logs = _categorize_logs(tmp_path)
        assert not logs.crashdata

    def test_a_report_without_a_pid_marker_is_still_crash_data(
        self, tmp_path: Path
    ) -> None:
        """Crash evidence must not depend on a pid being parseable out of it."""
        (tmp_path / "log_console.txt").write_text("console output\n")
        (tmp_path / "log_ffp_asan.4242").write_text(
            "AddressSanitizer: SEGV on unknown address\n"
        )
        logs = _categorize_logs(tmp_path)
        assert [Path(p).name for p in logs.crashdata] == ["log_ffp_asan.4242"]
        assert _extract_crash_pids(logs.crashdata) == []


class TestEntryPointMustMatchAStagedPath:
    """The entry-point check matched a basename, so its two halves could
    pass for different files.

    `staged` held basenames only, and the existence check ran against
    `testcase_dir / entry_point` without normalising it. An entry point of
    `../felt-ui-profile/user.js` matched a staged `assets/user.js` by name
    while `is_file()` succeeded against the generated profile outside the
    directory. Felt accepted it and the server answered it with a 404.
    """

    def test_a_traversing_entry_point_is_refused(self) -> None:
        """A path that leaves the staging directory is rejected outright."""
        from fx_audit_mcp.felt.evaluator import _sanitize_relpath

        with pytest.raises(ValueError):
            _sanitize_relpath("../felt-ui-profile/user.js")

    def test_a_basename_match_is_not_enough(self) -> None:
        """`assets/user.js` staged must not satisfy an entry point of `user.js`."""
        from fx_audit_mcp.felt.evaluator import _sanitize_relpath

        staged = {"assets/user.js"}
        assert _sanitize_relpath("user.js") not in staged

    def test_the_full_relative_path_matches(self) -> None:
        from fx_audit_mcp.felt.evaluator import _sanitize_relpath

        staged = {"assets/user.js"}
        assert _sanitize_relpath("assets/user.js") in staged


class TestCrashBeforeMarionetteConnects:
    """A report written before the session opens must not be thrown away.

    Firefox can write a sanitizer report and exit before Marionette accepts a
    connection. `connect()` then raised, the `finally` tore the run down, and
    the exception propagated -- so the caller got neither a crash result nor
    the report path, for a run that had in fact crashed.
    """

    def test_a_report_present_at_startup_failure_is_a_crash(
        self, tmp_path: Path
    ) -> None:
        """The decision the evaluator now makes: report wins over the error."""
        (tmp_path / "log_console.txt").write_text("startup\n")
        (tmp_path / "log_ffp_asan.991").write_text(
            "==991==ERROR: AddressSanitizer: SEGV on unknown address\n"
        )
        logs = _categorize_logs(tmp_path)
        crashed = any(
            Path(p).is_file() and Path(p).stat().st_size > 0 for p in logs.crashdata
        )
        assert crashed
        assert [Path(p).name for p in logs.crashdata] == ["log_ffp_asan.991"]

    def test_no_report_means_the_startup_error_stands(self, tmp_path: Path) -> None:
        (tmp_path / "log_console.txt").write_text("startup\n")
        logs = _categorize_logs(tmp_path)
        crashed = any(
            Path(p).is_file() and Path(p).stat().st_size > 0 for p in logs.crashdata
        )
        assert not crashed

    def test_an_empty_report_file_is_not_a_crash(self, tmp_path: Path) -> None:
        """Sanitizers create log_path eagerly; presence alone proves nothing."""
        (tmp_path / "log_ffp_asan.991").write_text("")
        logs = _categorize_logs(tmp_path)
        assert logs.crashdata
        assert not any(
            Path(p).is_file() and Path(p).stat().st_size > 0 for p in logs.crashdata
        )


class TestUrlForEncodesTheStagedName:
    """`url_for` interpolated the staged name raw.

    `test#case.html` made the browser treat `#case.html` as a fragment and
    request `/test`; the server returned 404 for a file it was serving. The
    server-side half -- Sapphire decoding the path before parsing the URL --
    is fixed in grizzly 1.5.2; this is the client side.
    """

    def _url(self, name: str) -> str:
        from fx_audit_mcp.felt.evaluator import _TestcaseServer

        return _TestcaseServer.url_for(SimpleNamespace(port=8080), name)

    def test_a_hash_is_encoded_rather_than_becoming_a_fragment(self) -> None:
        assert self._url("test#case.html").endswith("/test%23case.html")

    def test_a_question_mark_is_encoded_rather_than_becoming_a_query(self) -> None:
        assert self._url("a?b.html").endswith("/a%3Fb.html")

    def test_a_subdirectory_separator_survives(self) -> None:
        assert self._url("assets/t.html").endswith("/assets/t.html")

    def test_a_space_is_encoded(self) -> None:
        assert self._url("my file.html").endswith("/my%20file.html")
