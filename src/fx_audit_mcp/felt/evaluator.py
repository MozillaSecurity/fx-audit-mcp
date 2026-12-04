#!/usr/bin/env python3
"""Run a testcase in the browser a real Felt sign-in spawns.

`browser_evaluator` cannot do this. On an `--enable-enterprise` build a bare
launch comes up as the Felt sign-in UI, and `MOZ_BYPASS_FELT` only avoids that
by producing a browser the fork's surface is missing from: the Felt actors are
registered under `Services.felt?.isFeltUI()`, which the bypass makes false, so
they are not in the process at all, and there is no console policy, no SSO
token and no SQLite DEK. A clean result from such a browser is evidence only
for fork-modified shared code.

The sequence here is the one the fork's own tests use:

    mock console + SSO (the fork's own servers, see felt/console.py)
      -> launch the Felt UI with Marionette
      -> fill #felt-form__email and click #felt-form__sign-in-btn, in chrome
      -> Felt authenticates, fetches the primarySecret, spawns the browser
      -> read <managed profile>/MarionetteActivePort, attach to the child
      -> open the testcase in the child and wait

Deliberately not built on grizzly/ffpuppet. Those own the launch and the profile
of the process they start, which here is the Felt UI -- the wrong process. Their
prefs would land on the wrong profile and their liveness check would watch the
wrong tree. What is kept is everything that travels by environment inheritance,
because the Felt UI's environment is the spawned browser's: `ASAN_OPTIONS=
log_path` means reports from the spawned browser and its content processes land
where this can find them, and `ffpuppet.helpers.SANDBOX_ENV_VARS` gives
`enable_sandbox` the same meaning here as under `browser_evaluator`. Their
parsers then turn the logs into the same result model.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import suppress
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Literal
from urllib.parse import unquote

from ffpuppet.helpers import SANDBOX_ENV_VARS

from ..models import BrowserCrashInfo
from ..sanitizer_options import asan_options_env
from .console import FeltConsole
from .marionette import Marionette

# The Felt UI needs its own Marionette port, and the spawned browser gets one
# from the console's extra_prefs (marionette.port = 0). 2828 is the default and
# a singleton: a leftover Felt UI holding it makes the next launch exit 69 while
# a client connects to the stale instance and reports success. Always allocate.
_FELT_UI_PORT_BASE = 2900


def apply_sandbox_env(env: dict[str, str], *, enable_sandbox: bool) -> None:
    """Set the requested Firefox sandbox state in the launch environment.

    Firefox checks for sandbox-disable settings by presence, so the function
    removes them to enable sandboxes and sets them to disable sandboxes.
    The browser started by Felt inherits these settings. Using ffpuppet's
    list keeps the affected sandboxes consistent with `browser_evaluator`.

    Args:
        env: Launch environment to update in place.
        enable_sandbox: Whether to leave the Firefox process sandboxes enabled.
    """
    for sandbox_var in SANDBOX_ENV_VARS:
        if enable_sandbox:
            env.pop(sandbox_var, None)
        else:
            env[sandbox_var] = "1"


SIGN_IN_JS = """
  const email = document.querySelector("#felt-form__email");
  if (!email) return {ok: false, why: "no #felt-form__email"};
  email.value = arguments[0];
  email.dispatchEvent(new Event("input", {bubbles: true}));
  const btn = document.querySelector("#felt-form__sign-in-btn");
  if (!btn) return {ok: false, why: "no #felt-form__sign-in-btn"};
  if (btn.disabled) return {ok: false, why: "sign-in button still disabled"};
  btn.click();
  return {ok: true};
"""

# The identity provider page the SSO server serves is a real form: it posts to
# /auth, which is what sets the sign-in cookie. Clicking the Felt sign-in button
# only gets as far as rendering it, so a session needs two interactions, not
# one. Without this the Felt UI logs `SSO login timed out`.
SUBMIT_IDP_JS = """
  const btn = document.querySelector("#submit");
  if (!btn) return {ok: false, why: "identity-provider form not loaded yet"};
  btn.click();
  return {ok: true};
"""

OPEN_TESTCASE_JS = """
  const gb = window.gBrowser;
  if (!gb) return {ok: false, why: "no gBrowser in the spawned browser"};
  // A null principal, not the system principal. The triggering principal is
  // what the load is attributed to, and it decides the security checks and the
  // process the document lands in. Opening with the system principal describes
  // a load chrome itself started, which is not the threat being audited and can
  // place the document somewhere web content never would be. A null principal
  // is an untrusted, opaque origin -- the closest chrome can get to "some page
  // navigated here".
  gb.selectedTab = gb.addTab(arguments[0], {
    triggeringPrincipal: Services.scriptSecurityManager.createNullPrincipal({}),
  });
  return {ok: true, tabs: gb.tabs.length};
"""

# Read after the testcase has had a moment to load. remoteType is the process
# class the document actually landed in -- `web`, `webIsolated=<site>`, `file`,
# `privilegedabout` and so on -- and is the cheapest honest answer to "did this
# run as web content". Reported in the result so a caller never has to infer it.
REMOTE_TYPE_JS = """
  const b = window.gBrowser && window.gBrowser.selectedBrowser;
  if (!b) return {ok: false, why: "no selectedBrowser"};
  return {
    ok: true,
    remoteType: b.remoteType,
    uri: b.currentURI && b.currentURI.spec,
  };
"""

# The Felt UI's own window, for the `felt_ui` attacker position.
#
# Felt actors are registered under `MOZ_ENTERPRISE && Services.felt?.isFeltUI()`,
# true only in this process. The browser Felt *spawns* has isFeltUI() false, so
# a testcase there gets `NotFoundError: No such JSProcessActor 'FeltProcess'`
# and the fork's whole actor surface is untestable from it.
#
# `felt.xhtml` has no gBrowser, so this is not OPEN_TESTCASE_JS against a
# different target: it drives `#portal-browser` by id. That element is the
# captive-portal slot, and loading it this way is not a harness invention --
# it is what `CaptivePortal.showOverlay` does with a real portal URL, including
# the private browsing id on the null principal, without which the origin
# attributes do not match the docshell and the document does not land where a
# portal page lands. The id is read from FeltCommon rather than hardcoded so a
# change in the fork carries over.
#
# `#browser` is deliberately untouched: it holds the console sign-in document,
# and replacing it ends the session this tool just established.
OPEN_TESTCASE_IN_FELT_UI_JS = """
  const browser = document.getElementById("portal-browser");
  if (!browser) return {ok: false, why: "no #portal-browser in the Felt UI"};
  const { FeltCommon } = ChromeUtils.importESModule(
    "chrome://felt/content/FeltCommon.sys.mjs"
  );
  const pane = document.querySelector(".felt-login__portal");
  if (pane) pane.classList.remove("is-hidden");
  browser.fixupAndLoadURIString(arguments[0], {
    triggeringPrincipal: Services.scriptSecurityManager.createNullPrincipal({
      privateBrowsingId: FeltCommon.PRIVATE_BROWSING_ID,
    }),
  });
  return {ok: true, privateBrowsingId: FeltCommon.PRIVATE_BROWSING_ID};
"""

# REMOTE_TYPE_JS's reading, against the portal browser.
FELT_UI_REMOTE_TYPE_JS = """
  const b = document.getElementById("portal-browser");
  if (!b) return {ok: false, why: "no #portal-browser"};
  return {
    ok: true,
    remoteType: b.remoteType,
    uri: b.currentURI && b.currentURI.spec,
  };
"""


class _TestcaseServer:
    """Serve testcase files over loopback HTTP and record browser requests.

    Serving from a local HTTP address gives the testcase a web origin
    subject to Firefox's HTTP security rules. The HTTP handler writes a
    separate log to show which files Firefox requested even when the page
    emits no browser messages.
    """

    def __init__(self, directory: Path, log_path: Path):
        """Start a local HTTP file server on a port assigned by the operating system.

        Args:
            directory: Directory to serve as the HTTP document root.
            log_path: File to create or replace with HTTP request messages.
        """
        self._log = log_path.open("w", encoding="utf-8", buffering=1)
        log = self._log

        class Handler(SimpleHTTPRequestHandler):
            """Serve testcase files and log each request."""

            # Renamed from the base's `format`, which shadows a builtin.
            def log_message(  # pylint: disable=arguments-differ
                self, fmt: str, *args: object
            ) -> None:
                """Write an HTTP request message with its timestamp and client address.

                Args:
                    fmt: Format string supplied by the HTTP request handler.
                    *args: Values to interpolate into the format string.
                """
                log.write(
                    f"{time.strftime('%H:%M:%S')} {self.address_string()} "
                    f"{fmt % args}\n"
                )

        self._httpd = ThreadingHTTPServer(
            ("127.0.0.1", 0), partial(Handler, directory=str(directory))
        )
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def url_for(self, name: str) -> str:
        """Build the address that Firefox uses to request a testcase file.

        Args:
            name: File name relative to the document root.

        Returns:
            The local HTTP URL for the named file.
        """
        return f"http://127.0.0.1:{self.port}/{name}"

    def stop(self) -> None:
        """Shut down the HTTP server and close its request log.

        Each cleanup step handles its own errors so a server shutdown failure
        does not prevent closing the request log. Repeated calls are safe.
        """
        with suppress(Exception):
            self._httpd.shutdown()
        with suppress(Exception):
            self._httpd.server_close()
        with suppress(Exception):
            self._log.close()


def _browser_output(stdout_path: Path, dest: Path) -> Path | None:
    """Separate the managed browser's messages from the Felt sign-in window's log.

    The function selects the lines wrapped by Felt's browser logger and
    writes their text with the reported process IDs. This gives callers a
    separate log for messages relayed from the browser Felt starts.

    Args:
        stdout_path: File containing the Felt UI's captured standard output.
        dest: File to write if relayed browser messages are found.

    Returns:
        The output path, or None if the input file or matching records are absent.
    """
    if not stdout_path.is_file():
        return None
    pattern = re.compile(r'Felt(?:Browser|Process\w*):\s*"\[(\d+)\]:\s*(.*)"\s*$')
    lines: list[str] = []
    for raw in stdout_path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = pattern.search(raw)
        if m:
            lines.append(f"[pid={m.group(1)}] {m.group(2)}")
    if not lines:
        return None
    dest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dest


def _default_dlp_wasm(firefox_root: Path) -> Path | None:
    """Locate the Firefox checkout's WebAssembly fixture for data loss prevention.

    The function checks for the module under Firefox's content-analysis
    tests. Returning None when it is absent lets unrelated evaluations
    run. The mock console returns HTTP 404 if Firefox requests a module
    and none is available.

    Args:
        firefox_root: Firefox Enterprise source checkout.

    Returns:
        The module path if the fixture exists, otherwise None.
    """
    candidate = (
        firefox_root
        / "toolkit"
        / "components"
        / "contentanalysis"
        / "tests"
        / "xpcshell"
        / "content_analysis_wasm.wasm"
    )
    return candidate if candidate.is_file() else None


def _require_enterprise_build(firefox_binary: Path) -> None:
    """Reject builds whose application metadata does not identify Firefox Enterprise.

    The Felt evaluator needs Firefox's enterprise sign-in window. It
    checks the product name in application.ini beside the executable so an
    ordinary Firefox build fails before startup. Missing or unreadable
    metadata leaves the build unclassified and the launch can continue.

    Args:
        firefox_binary: Firefox executable to identify.

    Raises:
        RuntimeError: Readable metadata does not identify Firefox Enterprise.
    """
    app_ini = firefox_binary.parent / "application.ini"
    try:
        ini = app_ini.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return  # Unpackaged build; cannot classify, so do not guess.
    if re.search(r"^Name=FirefoxEnterprise\s*$", ini, re.MULTILINE):
        return
    raise RuntimeError(
        f"{firefox_binary} is not a Firefox Enterprise build, so there is no "
        "Felt sign-in to drive and no console to point it at. Use "
        "browser_evaluator for a mozilla-central build; this tool exists only "
        "for targets that need a live enterprise session."
    )


def _reject_blocked_prefs(prefs: dict[str, str | int | bool] | None) -> None:
    """Reject blocked Firefox preferences before the Felt session starts.

    The check compares requested preference names with the blocklist used by
    `browser_evaluator`. This applies the same restrictions before preferences
    reach the sign-in profile or the browser that receives them from the
    mock console.

    Args:
        prefs: Optional preference overrides for either browser.

    Raises:
        ValueError: At least one requested preference is blocked.
    """
    # Imported here for the same reason as the callers' imports: module scope
    # would pull in grizzly.
    from ..browser_evaluator import (  # pylint: disable=import-outside-toplevel
        _load_pref_blocklist,
    )

    matched = sorted(set(prefs or {}) & set(_load_pref_blocklist()))
    if matched:
        raise ValueError(f"Blocked prefs detected: {', '.join(matched)}")


def _free_port(start: int = _FELT_UI_PORT_BASE) -> int:
    """Find a local port for automating the Felt sign-in window.

    The function tries binding successive ports on localhost so Firefox's
    Marionette listener can avoid ports already in use. It releases the
    first available port before Firefox binds it.

    Args:
        start: First port to try in the 200-port search range.

    Returns:
        The first port in the search range that could be bound.

    Raises:
        RuntimeError: No port in the search range could be bound.
    """
    import socket  # pylint: disable=import-outside-toplevel

    for offset in range(200):
        with socket.socket() as sock:
            try:
                sock.bind(("127.0.0.1", start + offset))
            except OSError:
                continue
            return start + offset
    raise RuntimeError(f"no free port in {start}..{start + 200}")


def _managed_profile_port_file(
    home: Path, timeout_s: float, log_dir: Path | None = None
) -> Path:
    """Wait for the browser launched by Felt to publish its automation port.

    Felt chooses the browser profile during sign-in. This function looks
    for the Marionette port file in the run's private profile locations so
    the evaluator can connect after the browser starts. A timeout names the
    locations checked and the available logs to help diagnose startup.

    Args:
        home: The run's private home directory.
        timeout_s: Time in seconds to wait for the port file.
        log_dir: Optional directory containing logs to cite on failure.

    Returns:
        Path to the port file in the managed profile.

    Raises:
        TimeoutError: No port file appeared before the deadline.
    """
    roots = [
        home / ".config" / "mozilla" / "firefoxenterprise",
        home / ".mozilla" / "firefoxenterprise",
    ]
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        for root in roots:
            if not root.is_dir():
                continue
            found = sorted(root.glob("*/MarionetteActivePort"))
            if found:
                return found[-1]
        time.sleep(0.5)
    # Name the logs that exist rather than describing them. A message that
    # points at no file sends the caller guessing at paths under /tmp, which
    # turns one diagnosable failure into two undiagnosable ones.
    written = (
        sorted(str(p) for p in log_dir.glob("*.txt") if p.stat().st_size)
        if log_dir and log_dir.is_dir()
        else []
    )
    searched = ", ".join(str(r) for r in roots)
    raise TimeoutError(
        "the Felt UI did not spawn a browser that published a Marionette port"
        f" within {timeout_s:g}s. Looked for */MarionetteActivePort under:"
        f" {searched}."
        " Check the Felt log for 'Not enough cookies!!' (the SSO server set no"
        " cookie) or for the sign-in never being driven."
        f" Logs with content: {
            ', '.join(written)
            or '(none were written -- the UI itself probably never started)'
        }"
    )


async def felt_browser_evaluator(  # pragma: no cover
    file_paths: dict[str, Path],
    entry_point: str,
    firefox_binary: Path,
    firefox_root: Path,
    timeout: int = 120,
    email: str = "nobody@mozilla.org",
    prefs: dict[str, str | int | bool] | None = None,
    policies: dict[str, object] | None = None,
    dlp_wasm: Path | None = None,
    account: dict[str, object] | None = None,
    enable_sandbox: bool = False,
    attacker_process: Literal["spawned", "felt_ui"] = "spawned",
    asan_options: dict[str, str | int | bool] | None = None,
) -> BrowserCrashInfo:
    """Run a testcase in the browser a real Felt sign-in spawns.

    The testcase is served over HTTP on 127.0.0.1, so it loads as ordinary web
    content in a web content process, and is opened with a null triggering
    principal rather than the system principal.

    **How to prove your testcase ran.** Pass `prefs={"fuzzing.enabled": True}`
    and `FuzzingFunctions` is available, exactly as under `browser_evaluator`.
    Prefs reach the spawned browser through the console's `extra_prefs`, which
    is the only path that works -- Felt chooses that browser's profile, so a
    profile written here would be the wrong one.

    The request log is the more robust proof, and needs no prefs at all:

    - `logs.stdout` contains `log_stdout_requests.txt`, one line per HTTP
      request the testcase made. Have the page fetch a uniquely named
      sub-resource and look for it there. That is positive proof the document
      loaded *and* that its script ran, and it depends on no logging
      configuration at all.
    - `logs.stdout` also contains `log_stdout_session.txt`, recording
      `remote_type` -- the process class the document landed in. `web` or
      `webIsolated=<site>` is a web content process; `file` would mean
      something is wrong with the serving. It also records `enable_sandbox`,
      so a finding's artifacts show which process boundary was in force.
    - `logs.stderr` contains `log_stderr_browser.txt`, the spawned browser's
      own output, demultiplexed from the Felt UI's log and prefixed by pid.
      Note that `console.log`/`console.error` from *content* does not reliably
      appear here even with the console MOZ_LOG module enabled, which is why
      the request log is the recommended mechanism.

    Args:
        file_paths: Testcase files, keyed by the name to serve them as. All of
            them are served, so any can be used as a proof token.
        entry_point: Which of those files to open.
        firefox_binary: The `--enable-enterprise` build to launch.
        firefox_root: The checkout holding `mach` and the enterprise harness,
            whose mock console servers this starts.
        timeout: Seconds to let the testcase run once it is open.
        email: Address to sign in with; any address is accepted.
        prefs: Preferences for the *spawned* browser, delivered through the
            console's config response. Added to the entries the fork already
            sends, never replacing them -- `marionette.port` is how this tool
            attaches to the spawned browser at all. Checked against the
            `FIREFOX_PREF_BLOCKLIST` file exactly as `browser_evaluator`
            checks its prefs.js; a match raises ValueError before anything
            launches, and the caller cannot disable the guard.
        policies: Enterprise policies for the spawned browser, merged into the
            console's `/api/browser/policies` response as policy name ->
            value. The stock mock console renders a fixed menu --
            BlockAboutConfig, AccessConnector, ExtensionSettings,
            DisableSafeMode, Watermark, SignOut -- and has no toggle for
            SitePolicies or DataLossPrevention, so a target gated on one of
            those is unreachable without this. Unlike `prefs`, a value here
            replaces one the fork sent: those come from toggles and are
            defaults, and nothing in the session handshake depends on them.
            Delivered over the Felt session like every other policy, so the
            code under test sees a policy that arrived the way a real one
            does. Recorded in `log_stdout_session.txt`.
        dlp_wasm: WebAssembly module to answer the DLP module fetch with.
            Defaults to the fork's own test double under
            `toolkit/components/contentanalysis/tests/`, which the stock mock
            console does not serve at all -- it answers 404, leaving
            `WasmModuleBackend` nothing to fetch and the whole DLP path
            unreachable. **That double implements the real module's ABI but
            does no matching**: it reads the verdict out of the submitted
            content instead. So it supports findings about fetching,
            compiling, instantiating and marshalling across the sandbox
            boundary -- the fork's own code -- and supports nothing about
            matching behaviour. Which module was served is recorded in
            `log_stdout_session.txt`; say so in any finding that depends on it.
        attacker_process: Which browser the testcase is loaded into, and so
            which process your attacker occupies.

            `spawned` (default) is the browser Felt launches after sign-in --
            ordinary browsing, and the right position for anything a user
            reaches by visiting a site.

            `felt_ui` loads it into the Felt UI's own `#portal-browser`
            instead. That matters because the Felt actors -- `FeltProcess`,
            `FeltWindow`, `FeltErrorWindow`, `ContextMenu` -- are registered
            under `Services.felt?.isFeltUI()`, true only in the Felt UI
            process. From `spawned`, `getActor("FeltProcess")` raises
            `NotFoundError` and the fork's actor surface cannot be tested at
            all; a clean result from there says nothing about it.

            This is a real position, not a harness contrivance. The same
            `#portal-browser`, loaded the same way, is where
            `CaptivePortal.showOverlay` puts a captive portal page -- content
            the fork's own comment calls "untrusted third-party content". The
            enterprise's SSO/IdP page and anything reachable from it also
            render in that tree. So a finding here has a precondition worth
            stating (the document shares a process tree with the console
            session) but not an exotic one: a hotel network's portal page
            qualifies.

            `FeltProcess` is a JSProcessActor with no URL match, so it is
            addressable from any content process in that tree.
            `FeltWindowChild` additionally requires the SSO-callback URL
            match -- note that pattern drops the port, so the console host at
            any port satisfies it.
        account: FxA account fields overriding the console's default signed-in
            account, as returned by `/api/browser/account`. That endpoint is
            ours, not the fork's: `ConsoleClient` declares ten console
            endpoints and the fork's mock console implements eight, so
            without it `getFxAccountData()` rejects and every target behind
            account or Sync state dead-ends.

            The default fixture carries `uid`, `email` and `verified`,
            which is enough for the account to exist. It deliberately carries
            no `sessionToken` and no `scopedKeys`: the console serves none of
            `/api/fxa/*`, so either one would trade a clean failure for a
            browser that believes it holds a session or keys it cannot use.
            A target needing real Sync crypto must supply its own here and
            record it with the finding -- and treat a result that depends on
            fabricated credentials as unproven, since a real console would
            not have issued them.
        enable_sandbox: Leave the sandbox enabled in the spawned browser. Same
            name, type and default as `browser_evaluator`'s, and the same
            seven `MOZ_DISABLE_*_SANDBOX` variables, so a testcase moves
            between the two evaluators without changing which boundary is in
            force. Off by default, matching `browser_evaluator`: a content
            process that cannot make the faulting access does not report the
            defect. Turn it on to prove a finding survives the real boundary.
            The state used is recorded in `log_stdout_session.txt`.
        asan_options: Optional AddressSanitizer runtime options applied on top
            of this evaluator's defaults, as `{"option": value}`. Same name,
            type, default and allowlist as `browser_evaluator`'s, so a
            testcase moves between the two without changing them. Only
            allocator-shaping options are accepted; `{"quarantine_size_mb": 0}`
            lets a freed chunk be reclaimed at once, which is what turning a
            use-after-free into a controlled fault requires.

            They reach the testcase by the same inheritance the crash reports
            use: these are set on the Felt UI, and the browser it spawns
            inherits them.

    Returns:
        The same `BrowserCrashInfo` shape `browser_evaluator` returns, so a
        caller does not have to special-case which evaluator produced it.
        `timed_out` means the browser stopped answering -- a real hang -- and
        not merely that the testcase ran for its whole window without crashing,
        which is the ordinary no-crash outcome and reports False.

    Raises:
        FileNotFoundError: The binary does not exist.
        RuntimeError: The session could not be established.
        ValueError: `prefs` names a pref on the FIREFOX_PREF_BLOCKLIST file,
            or an `asan_options` entry is not allowed or malformed.
    """
    # Imported here to keep the module importable without grizzly installed.
    from ..browser_evaluator import (  # pylint: disable=import-outside-toplevel
        _categorize_logs,
        _crashed_process_fields,
        _extract_crash_pids,
    )

    if not firefox_binary.exists():
        raise FileNotFoundError(f"Firefox binary not found at {firefox_binary}")
    _require_enterprise_build(firefox_binary)
    _reject_blocked_prefs(prefs)

    felt_port = _free_port()
    work = Path(tempfile.mkdtemp(prefix="fxe-felt-eval-"))
    log_dir = work / "logs"
    log_dir.mkdir()
    profile = work / "felt-ui-profile"
    profile.mkdir()
    runtime_dir = work / "runtime"
    runtime_dir.mkdir(mode=0o700)
    home_dir = work / "home"
    home_dir.mkdir(mode=0o700)
    # user.js, not prefs.js: writing prefs.js into a fresh profile makes Felt
    # report "Previous FELT session ended unexpectedly" and take another path.
    # marionette.port is a pref, not a command-line flag -- `--marionette` only
    # switches the server on. The spawned browser gets its own port from the
    # console's extra_prefs (marionette.port = 0), so the two cannot collide.
    #
    # `should_not_close_window` is what makes attacker_process="felt_ui"
    # possible at all. On a successful sign-in the Felt parent sends
    # `FeltParent:TransitionFeltToBackground`, and `Felt.sys.mjs` answers it
    # with `enterLastWindowClosingSurvivalArea()` + `closeWindow()` -- the
    # process survives but the window, and with it the chrome document holding
    # `#portal-browser`, is destroyed. Every `felt_ui` call then died on
    # "no such window: Browsing context has been discarded".
    #
    # `closeWindow()` checks this pref first and returns early -- the fork's
    # own hook for "tests need to run code on FELT while Browser is running",
    # which is exactly this. It must go in the Felt UI's *own* profile: the
    # `prefs` parameter travels through the console's config response, which
    # only the spawned browser fetches, so it cannot reach this process.
    #
    # Under attacker_process="felt_ui" the caller's prefs have to be written
    # here as well. They otherwise travel only in the console's config
    # response, which the *spawned* browser fetches and this process does
    # not -- so `fuzzing.enabled` never took effect in the Felt UI and
    # `FuzzingFunctions` was undefined in exactly the document this mode
    # exists to create. The evaluator still returned crashed:false,
    # timed_out:false, so a probe that never ran looked like a clean
    # negative.
    #
    # Written for both positions rather than only felt_ui: a pref the caller
    # asked for should hold wherever its testcase lands, and the spawned
    # browser gets the same values through the console regardless. They are
    # already blocklist-checked by `_reject_blocked_prefs` above.
    extra_user_prefs = "".join(
        f"user_pref({json.dumps(name)}, {json.dumps(value)});\n"
        for name, value in (prefs or {}).items()
    )
    (profile / "user.js").write_text(
        'user_pref("enterprise.log_level", "all");\n'
        'user_pref("enterprise.felt_tests.should_not_close_window", true);\n'
        f'user_pref("marionette.port", {felt_port});\n' + extra_user_prefs,
        encoding="utf-8",
    )

    testcase_dir = work / "testcase"
    testcase_dir.mkdir()
    for name, src in file_paths.items():
        dst = testcase_dir / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)

    wasm = dlp_wasm if dlp_wasm is not None else _default_dlp_wasm(firefox_root)
    console = FeltConsole(
        firefox_root,
        log_path=log_dir / "log_console.txt",
        extra_prefs=prefs or {},
        extra_policies=policies or {},
        dlp_wasm=wasm,
        account=account or {},
    )
    requests_log = log_dir / "log_stdout_requests.txt"
    server = _TestcaseServer(testcase_dir, requests_log)
    proc: subprocess.Popen[bytes] | None = None
    remote_type: object = None
    try:
        endpoints = console.start()
        asan_base = f"log_path={log_dir / 'log_ffp_asan'}:detect_leaks=0"
        asan_base = asan_options_env(asan_options, asan_base) or asan_base
        env = {
            **os.environ,
            "MOZ_ENTERPRISE_CONSOLE_URL": endpoints.console_url,
            "MOZ_DISABLE_NONLOCAL_CONNECTIONS": "0",
            # Chrome context is required to reach #felt-form__email, which is a
            # moz-input-text whose real input is in shadow DOM.
            "MOZ_REMOTE_ALLOW_SYSTEM_ACCESS": "1",
            # Inherited by the whole tree, so the spawned browser's reports land
            # here too -- that inheritance is what makes this work at all.
            # Caller options are layered on top, which is the same inheritance
            # again: the browser Felt spawns is where the testcase runs, so an
            # allocator option set here is what the testcase actually gets.
            "ASAN_OPTIONS": asan_base,
            # Every enterprise build brands itself `firefoxenterprise`, and
            # XREUserRunTimeDir is /run/user/<uid>/<remoting name>/. Two
            # instances therefore share one runtime directory and fight over one
            # DBus remote name: the loser logs `onNameLost` and exits, taking
            # its content processes with it ("Exiting due to channel error").
            # The Felt UI and the browser it spawns are two instances, so this
            # is not a concurrency edge case -- it happens on every run. Give
            # the run its own runtime directory.
            "XDG_RUNTIME_DIR": str(runtime_dir),
            # Felt derives the *managed* profile from the signed-in user under
            # the enterprise profile root in HOME, and the mock SSO returns the
            # same user every time, so successive runs would reuse one managed
            # profile. That profile is encrypted with the primarySecret the
            # console handed over, and `serve()` mints a fresh random
            # TEST_PRIMARY_SECRET per console process -- so the second run gets
            # a profile it cannot decrypt, fails in
            # EnterpriseStorageEncryption.load, and Marionette reports the
            # opaque "session not created: The connection was denied by the
            # user".
            # A private HOME gives each run its own managed profile, matching
            # the secret that run's console actually issued.
            "HOME": str(home_dir),
            # Set explicitly: an inherited XDG_CONFIG_HOME would otherwise still
            # point at the real one and put the managed profile back on the
            # shared path, defeating the private HOME above.
            "XDG_CONFIG_HOME": str(home_dir / ".config"),
            # Pointing XDG_RUNTIME_DIR somewhere private makes Firefox look for
            # a Wayland socket there and fail ("Failed to connect to Wayland
            # display .../runtime/wayland-0"). The display here is Xvfb, so say
            # so rather than letting it auto-detect into an empty directory.
            "MOZ_ENABLE_WAYLAND": "0",
            "GDK_BACKEND": "x11",
            # The same modules browser_evaluator sets, for the same reason and
            # by the same mechanism: the environment is inherited by the whole
            # tree, so the browser Felt spawns and its content processes get
            # them too. `console` is what carries a testcase's console.log and
            # console.error out of a content process -- without it page script
            # has no way to say anything, which a Felt session makes worse
            # because FuzzingFunctions needs a pref that cannot currently reach
            # the spawned browser. ChildProcessLifecycle is what maps a crashing
            # pid back to a process type.
            "MOZ_LOG": "console:5,PageMessages:5,ChildProcessLifecycle:5",
        }
        env.pop("MOZ_BYPASS_FELT", None)

        apply_sandbox_env(env, enable_sandbox=enable_sandbox)

        # Firefox needs a display; without one it exits with "Exiting due to
        # channel error" and Marionette never binds. grizzly handles this with
        # its own xvfb display mode, which is unavailable here because the
        # launch is not grizzly's.
        # `-ac` disables X access control on the server xvfb-run starts.
        #
        # Without it the only client that can reach this display is the
        # browser itself: xvfb-run writes a cookie to a private XAUTHORITY
        # that nothing else is told about, so an agent driving the browser
        # with xdotool or XTest gets "Authorization required, but no
        # authorization protocol specified", and lost the capability.
        #
        # Access control buys nothing here: the display is per-session,
        # on a throwaway server, inside a single-tenant container.
        launcher = (
            ["xvfb-run", "-a", "--server-args=-screen 0 1920x1080x24 -ac"]
            if sys.platform == "linux" and shutil.which("xvfb-run")
            else []
        )
        # Capture stdout as well as stderr: Felt's own diagnostics go through
        # console.debug, which lands on stdout. Discarding it leaves a failed
        # session with nothing to go on but "Exiting due to channel error".
        stderr_path = log_dir / "log_stderr.txt"
        stdout_path = log_dir / "log_stdout.txt"
        with stderr_path.open("wb") as stderr_fh, stdout_path.open("wb") as stdout_fh:
            # Not a context manager: the browser outlives this block and is
            # terminated explicitly below.
            proc = subprocess.Popen(  # pylint: disable=consider-using-with
                [
                    *launcher,
                    str(firefox_binary),
                    "-profile",
                    str(profile),
                    "-marionette",
                ],
                env=env,
                stdout=stdout_fh,
                stderr=stderr_fh,
            )

            felt_ui = Marionette(felt_port)
            felt_ui.connect(attempts=60)
            felt_ui.new_session()
            felt_ui.set_context("chrome")
            signed_in = felt_ui.execute_script(SIGN_IN_JS, [email])
            value = (
                signed_in.get("value", signed_in)
                if isinstance(signed_in, dict)
                else signed_in
            )
            if not (isinstance(value, dict) and value.get("ok")):
                raise RuntimeError(f"could not drive the Felt sign-in: {value}")

            # Second interaction: the identity provider's own form, rendered
            # in the Felt UI's content frame. Polled because the click above
            # only starts the navigation that produces it.
            _submit_idp_form(felt_ui, timeout_s=60)

            # The spawned browser is still waited for in both positions: it is
            # the signal that the session completed, and under `felt_ui` the
            # target may well be code that only the spawned browser runs.
            port_file = _managed_profile_port_file(
                home_dir, timeout_s=180, log_dir=log_dir
            )
            child = Marionette(int(port_file.read_text().strip()))
            child.connect(attempts=60)
            child.new_session()
            child.set_context("chrome")

            if attacker_process == "felt_ui":
                driver, open_js, probe_js = (
                    felt_ui,
                    OPEN_TESTCASE_IN_FELT_UI_JS,
                    FELT_UI_REMOTE_TYPE_JS,
                )
            else:
                driver, open_js, probe_js = (child, OPEN_TESTCASE_JS, REMOTE_TYPE_JS)

            opened = driver.execute_script(open_js, [server.url_for(entry_point)])
            opened_value = (
                opened.get("value", opened) if isinstance(opened, dict) else opened
            )
            if not (isinstance(opened_value, dict) and opened_value.get("ok")):
                raise RuntimeError(f"could not open the testcase: {opened_value}")

            # Read once the document has had a chance to commit; before that
            # remoteType still describes about:blank. Never fatal -- a crashed
            # or navigating tab legitimately has nothing to report, and losing
            # the result would be worse than losing this detail.
            with suppress(Exception):
                probed = driver.execute_script(probe_js, [])
                probed = (
                    probed.get("value", probed) if isinstance(probed, dict) else probed
                )
                if isinstance(probed, dict) and probed.get("ok"):
                    remote_type = probed.get("remoteType")

            window_expired = _wait_for_crash(log_dir, proc, timeout)
            # `timed_out` means a hang in browser_evaluator's vocabulary, and a
            # testcase that simply ran its window without crashing is not one.
            # Reporting True for every non-crashing run told two audits they
            # were chasing a hang; one escalated the timeout 30 -> 60 -> 180
            # against a browser that was perfectly healthy. Ask the browser
            # instead: an unresponsive child is the real thing this is for.
            timed_out = window_expired and not _child_responsive(child)
            with suppress(Exception):
                child.close()
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            with suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=20)
            if proc.poll() is None:
                proc.kill()
        console.stop()
        server.stop()

    # Written after the Felt UI has exited, so its stdout is complete. The
    # filenames are not cosmetic: _categorize_logs buckets by substring, so
    # "stderr" puts the browser's own output where a caller looks for a
    # testcase's output, "stdout" puts the request log alongside other
    # informational output, and anything matching neither would land in
    # crashdata and be read as a crash report.
    _browser_output(log_dir / "log_stdout.txt", log_dir / "log_stderr_browser.txt")

    # What the testcase actually became, recorded rather than left to be
    # inferred. remoteType is the process class the document landed in, and for
    # a tool whose whole purpose is "untrusted web content reaches privileged
    # surface" it is the difference between a result and a guess. Written to a
    # log rather than added to BrowserCrashInfo, which browser_evaluator shares.
    (log_dir / "log_stdout_session.txt").write_text(
        f"testcase_url: {server.url_for(entry_point)}\n"
        f"testcase_fetched: {_testcase_was_fetched(requests_log, entry_point)}\n"
        f"remote_type: {remote_type}\n"
        f"extra_prefs: {sorted((prefs or {}).items())}\n"
        f"extra_policies: {sorted(policies or {})}\n"
        f"dlp_wasm_served: {wasm}\n"
        f"account_overrides: {sorted((account or {}).items())}\n"
        f"enable_sandbox: {enable_sandbox}\n"
        f"attacker_process: {attacker_process}\n"
        "note: remote_type is the remoteType of the browser the testcase was\n"
        "      opened in -- the spawned browser's selectedBrowser, or the\n"
        "      Felt UI's #portal-browser under attacker_process=felt_ui\n"
        "      (felt.xhtml has no gBrowser, so there is no selectedBrowser\n"
        "      in that position). A web content\n"
        "      process reads as web or webIsolated=<site>; `file` would mean\n"
        "      the testcase was not served over HTTP and the security context\n"
        "      is wrong. testcase_fetched comes from the server's own request\n"
        "      log, so it says whether the document was served, not whether\n"
        "      script in it ran.\n",
        encoding="utf-8",
    )

    logs = _categorize_logs(log_dir)
    crash_pids = _extract_crash_pids(logs.crashdata)
    # parent_pid is None because the Felt UI's pid is not the spawned
    # browser's parent -- Felt launches that itself. Attribution does not
    # depend on it: _crashed_process_fields recovers every parent from the
    # MOZ_LOG prefix on the ChildProcessLifecycle records, which covers the
    # Felt UI and the browser under test alike.
    fields = _crashed_process_fields(logs, parent_pid=None)
    return BrowserCrashInfo(
        crashed=bool(crash_pids),
        timed_out=timed_out,
        logs=logs,
        **fields,
    )


def _submit_idp_form(felt_ui: Marionette, timeout_s: float) -> None:
    """Submit the identity provider's form inside the Felt sign-in window.

    The function switches Marionette to the web page and polls for the form
    that sets the login cookie Felt needs to launch the browser. It restores
    the browser UI context afterward so later commands can drive Felt.

    Args:
        felt_ui: Marionette session connected to the sign-in window.
        timeout_s: Number of seconds to poll for the form.

    Raises:
        RuntimeError: The form did not become available for submission.
    """
    # Restored in `finally` on both paths. The form is in the Felt UI's content
    # frame, so reaching it needs content context -- but the caller's session is
    # the Felt UI's, and leaving it in content context breaks anything chrome
    # that runs afterwards. That was latent until `attacker_process="felt_ui"`
    # gave the caller a reason to use this session again: the portal load reads
    # `document.getElementById("portal-browser")` off the *chrome* document, so
    # in content context it finds nothing, and the sign-in content context it
    # was left pointing at is discarded once Felt navigates on. Those are the
    # "no #portal-browser in the Felt UI" and "no such window / Browsing
    # context has been discarded" failures.
    felt_ui.set_context("content")
    try:
        deadline = time.time() + timeout_s
        last: object = None
        while time.time() < deadline:
            result = felt_ui.execute_script(SUBMIT_IDP_JS)
            value = result.get("value", result) if isinstance(result, dict) else result
            if isinstance(value, dict) and value.get("ok"):
                return
            last = value
            time.sleep(1)
        raise RuntimeError(
            f"the identity-provider form never rendered: {last}."
            " The Felt UI logs 'SSO login timed out' when this step is missed."
        )
    finally:
        felt_ui.set_context("chrome")


def _child_responsive(child: Marionette) -> bool:
    """Check whether the browser launched after sign-in can execute a command.

    The probe runs a small script through Firefox's Marionette automation
    protocol. The expected result shows that the browser can still respond after the
    wait ends, so an expired wait alone does not count as a hang.

    Args:
        child: Marionette session connected to the managed browser.

    Returns:
        True if the probe gives the expected answer, or False if it fails.
    """
    try:
        answer = child.execute_script("return 1 + 1;", [])
    except Exception:
        return False
    value = answer.get("value", answer) if isinstance(answer, dict) else answer
    return value == 2


# One access-log line: `15:18:04 127.0.0.1 "GET /x.html HTTP/1.1" 200 -`.
# Parsed rather than substring-matched: a literal `" 200 "` test reads a 200
# inside a path or a timestamp as a status, and a plain-text compare misses a
# name the browser had to percent-encode -- which would silently report the
# document as unserved, the exact failure this field replaced.
_REQUEST_LINE_RE = re.compile(
    r'"(?P<method>[A-Z]+) (?P<path>\S+) HTTP/[\d.]+" (?P<code>\d{3})'
)


def _testcase_was_fetched(requests_log: Path, entry_point: str) -> bool:
    """Check whether the server logged a successful request for the entry point.

    The check matches an HTTP 200 GET by decoded path, ignoring the query
    string. The server log can confirm the response even if the browser has
    yet to update its current page URL. A successful response does not
    establish that the page's script ran.

    Args:
        requests_log: Testcase server's HTTP request log.
        entry_point: Testcase-relative name of the file opened first.

    Returns:
        True if the matching GET succeeded, or False if absent or unreadable.
    """
    try:
        text = requests_log.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    want = unquote(entry_point.lstrip("/")).split("?", 1)[0]
    for line in text.splitlines():
        match = _REQUEST_LINE_RE.search(line)
        if not match:
            continue
        if match["code"] != "200" or match["method"] != "GET":
            continue
        if unquote(match["path"].lstrip("/")).split("?", 1)[0] == want:
            return True
    return False


def _wait_for_crash(log_dir: Path, proc: subprocess.Popen[bytes], timeout: int) -> bool:
    """Wait for a sanitizer log, shutdown of the Felt launcher, or the deadline.

    The poll checks for an AddressSanitizer report so a crash can end the
    test window early. The evaluator reads reports separately for crash
    details and probes the browser for a hang if no report appeared.

    Args:
        log_dir: Directory where the process tree writes sanitizer reports.
        proc: Subprocess handle for the Felt UI or its display wrapper.
        timeout: Number of seconds to poll for a report.

    Returns:
        False if a report file is seen, or True if the wait ends before one
        is detected.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        if any(log_dir.glob("log_ffp_asan*")):
            return False
        if proc.poll() is not None:
            # The Felt UI exited; a report may have been written on the way out.
            return not any(log_dir.glob("log_ffp_asan*"))
        time.sleep(0.5)
    return True
