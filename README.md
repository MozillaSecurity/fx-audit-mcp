# fx-audit-mcp

MCP tools for Firefox security auditing. Provides async Python tools and a
FastMCP server for running testcases in Firefox and SpiderMonkey, building
Firefox and NSS with ASAN, and querying Bugzilla — all with structured
Pydantic return types suitable for use with LLM agent frameworks.

## Tools

| Tool | Description |
|------|-------------|
| `browser_evaluator` | Run a multi-file testcase in ASAN Firefox via grizzly replay, detect crashes |
| `android_browser_evaluator` | Run a testcase in ASAN GeckoView (Fenix) on a connected Android device; opt-in, see [Firefox on Android](#firefox-on-android) |
| `package_testcase` | Bundle a testcase directory with prefs and env into a grizzly TestCase |
| `js_shell_evaluator` | Run a JS testcase in the SpiderMonkey shell, detect crashes and sanitizer output |
| `nss_gtest_evaluator` | Run an NSS GTest and report any ASan crash |
| `build_firefox` | Build Firefox via `mach build` with a specified MOZCONFIG |
| `build_nss` | Build NSS with ASAN via `security/nss/build.sh` |
| `search_bugs` | Search Bugzilla using raw REST query parameters |
| `get_bugs` | Fetch bugs by ID in bulk |
| `get_bug_comments` | Fetch all comments for a single bug |
| `get_bug_attachments` | Fetch attachments for a bug |

## Installation

```bash
pip install fx-audit-mcp
```

Requires Python 3.12+.

## Usage

### As Python functions

The execution tools (browser, JS shell, NSS gtest, Firefox/NSS build) are
async functions with structured Pydantic return types. The Bugzilla tools
are only available via the MCP server (see below).

```python
import asyncio
from pathlib import Path
from fx_audit_mcp import browser_evaluator, js_shell_evaluator

async def main():
    result = await browser_evaluator(
        # Maps the name each file takes in the testcase to its path on disk,
        # so testcases may span several files and include binary assets.
        # Use forward slashes for subdirectories ("sub/frame.html").
        file_paths={
            "test.html": Path("/repro/test.html"),
            "boom.js": Path("/repro/boom.js"),
            "font.woff2": Path("/repro/font.woff2"),
        },
        entry_point="test.html",
        firefox_binary=Path("/path/to/obj-firefox-asan/dist/bin/firefox"),
        timeout=30,
    )
    print(result.crashed, result.timed_out)
    # Complete, untruncated logs are on disk; result.logs holds their paths,
    # grouped into stderr/stdout/crashdata.
    # The ASAN report is in crashdata (log_ffp_asan_<pid>.txt), not stderr.
    for log in result.logs.crashdata:
        print(Path(log).read_text()[:500])
    # Logs live in a fresh temp directory that is never deleted; cleaning it
    # up is up to you: shutil.rmtree(Path(result.logs.stderr[0]).parent)

asyncio.run(main())
```

### As an MCP server

`fx-audit-mcp` exposes all execution tools (browser, JS shell, NSS gtest,
Firefox/NSS build) as an MCP server over stdio:

```bash
fx-audit-mcp
```

`fx-audit-bugzilla-mcp` exposes the Bugzilla query tools separately:

```bash
BUGZILLA_API_KEY=your_key fx-audit-bugzilla-mcp
```

Set `BUGZILLA_URL` to override the default Mozilla Bugzilla instance.

**Claude Desktop / Claude Code `.mcp.json` example:**

```json
{
  "mcpServers": {
    "fx-audit": {
      "command": "fx-audit-mcp",
      "env": {
        "FIREFOX_SOURCE_ROOT": "/path/to/firefox",
        "FIREFOX_BINARY": "/path/to/firefox/obj-firefox-asan/dist/bin/firefox"
      }
    },
    "fx-audit-bugzilla": {
      "command": "fx-audit-bugzilla-mcp",
      "env": {
        "BUGZILLA_API_KEY": "your_key_here"
      }
    }
  }
}
```

### With pydantic-ai

Tools integrate directly with pydantic-ai agents:

```python
from pydantic_ai import Agent
from fx_audit_mcp import browser_evaluator, js_shell_evaluator

agent = Agent(
    "anthropic:claude-opus-4-7",
    tools=[browser_evaluator, js_shell_evaluator],
)
```

## Firefox on Android

`android_browser_evaluator` runs a testcase in an ASAN GeckoView (Fenix) build
on an Android device that is already running. The device and APK are set up
outside the tool with fxpoppet. The MCP server only registers the tool when
`FX_AUDIT_ENABLE_ANDROID` is set (step 4).

1. Download the SDK and system image, then boot the emulator. The emulator
   needs `/dev/kvm`, so run this on a host where KVM is available. The boot
   command blocks while the emulator runs:

   ```bash
   fxpoppet-emulator --no-launch
   fxpoppet-emulator --headless --skip-dl
   ```

2. Fetch the ASAN GeckoView APK and prepare it on the device:

   ```bash
   fuzzfetch --os Android --cpu x86_64 --asan -n gv
   fxpoppet --prep gv/target.apk
   ```

3. Fetch `llvm-symbolizer`, which fxpoppet uses on the host to symbolize ASAN
   reports. The `--target llvm-symbolizer` option exists only on fuzzfetch's
   unreleased `llvm-symbolizer` branch, not in 16.1.0, so install that branch
   until it is released:

   ```bash
   pip install git+https://github.com/MozillaSecurity/fuzzfetch@llvm-symbolizer
   fuzzfetch --target llvm-symbolizer -n llvm
   export LLVM_SYMBOLIZER_PATH=$PWD/llvm/llvm-symbolizer
   ```

   Any host llvm-symbolizer works: point `LLVM_SYMBOLIZER_PATH` (or
   `ASAN_SYMBOLIZER_PATH`) at it, or put it on `PATH`.

4. Start the server with Android enabled (`ANDROID_SERIAL` is needed when more
   than one device is connected):

   ```bash
   FX_AUDIT_ENABLE_ANDROID=1 fx-audit-mcp
   ```

Sanitizer options on the device are fixed by fxpoppet, so the tool takes no
ASAN or UBSAN options.

## Environment Variables

| Variable | Used by | Description |
|----------|---------|-------------|
| `BUGZILLA_API_KEY` | `fx-audit-bugzilla-mcp` | Required; your Bugzilla API key |
| `BUGZILLA_URL` | `fx-audit-bugzilla-mcp` | Bugzilla REST base URL (default: Mozilla's) |
| `FIREFOX_SOURCE_ROOT` | `fx-audit-build-firefox` | Default `--firefox-dir` for the CLI entry point |
| `FX_AUDIT_ENABLE_ANDROID` | `fx-audit-mcp` | When non-empty, registers `android_browser_evaluator` |
| `ANDROID_SERIAL` | `android_browser_evaluator` | Device to use; required with several devices. A `host:port` serial is `adb connect`ed first |
| `LLVM_SYMBOLIZER_PATH` | `android_browser_evaluator` | llvm-symbolizer for ASAN reports; `PATH` is searched if unset |

## Crash Detection

Every tool writes complete logs to a fresh temp directory each run and
returns their paths in `logs` instead of the contents, so they can be grepped
rather than truncated to fit. The build tools return `stderr`/`stdout`; the
evaluators add `crashdata`.
The directory is never deleted and logs are unbounded, so callers should clean
up — take the parent of any returned path. The returned paths are only
meaningful to a client sharing a filesystem with the server.

- **browser_evaluator**: Crash signatures in `ignored_signatures/` (FuzzManager
  format) are filtered out before returning, so common shutdown hangs don't
  pollute results. The ASAN report is in `crashdata`
  (`log_ffp_asan_<pid>.txt`), not `stderr`.
- **js_shell_evaluator**: Detects crashes via negative exit code (signal) or
  `AddressSanitizer`/`UndefinedBehaviorSanitizer` in stderr. JS errors (positive
  exit codes) are not treated as crashes. Crash diagnostics arrive on stderr,
  so on a crash `crashdata` names that same stderr file.
- **android_browser_evaluator**: Same results as `browser_evaluator`. The ASAN
  report is `log_asan.txt` in `crashdata`.
- **nss_gtest_evaluator**: Detects `AddressSanitizer` in stdout or stderr, and
  `crashdata` names whichever of those files carried the report.

A run that hits its time limit does not raise: the evaluators return
`timed_out: true` with the logs, which show how far the run got before the
hang. For the browser this means a process was still busy executing when the
window expired (it is aborted to capture stacks); an idle browser at the time
limit is a normal clean run, since testcases are not expected to close the
browser. A timed-out browser is never reported as a crash, since the report
that abort produces is a hang.

The JS shell and NSS gtest evaluators do report a crash on a timed-out run,
when the log holds a sanitizer report the process finished writing — UBSAN does
not halt on error, so a testcase can trip it and then hang. Since a kill can
cut a report off mid-stack, a timeout is judged on the report's closing
`SUMMARY:` line rather than any mention of the sanitizer, and the exit code is
ignored because it is the kill signal rather than a fault.

## Development

```bash
# Install with dev dependencies
uv sync --group dev

# Run tests
uv run pytest

# Lint and format
uv run ruff check --fix .
uv run ruff format .

# Type check
uv run mypy src/

# Install pre-commit hooks
uv run pre-commit install
```

## License

[Mozilla Public License 2.0](https://www.mozilla.org/en-US/MPL/2.0/)
