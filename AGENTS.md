# fx-audit-mcp

Firefox security audit MCP tools. Provides async Python functions and a FastMCP
server for running testcases in Firefox and SpiderMonkey, building Firefox/NSS
with ASAN.

## Project Structure

```
src/fx_audit_mcp/          # Main package
  __init__.py                  # Public API re-exports
  models.py                    # Pydantic return types (BrowserCrashInfo, BuildResult, ...)
  browser_evaluator.py         # Run testcase in ASAN Firefox via grizzly
  android_browser_evaluator.py # Run testcase in ASAN GeckoView on an Android emulator via grizzly + fxpoppet
  asan_symbolize.py            # Symbolize Android ASAN reports on the host (Breakpad .sym or llvm-symbolizer)
  android_emulator.py          # CLI: boot/stop headless emulators, one per agent
  js_shell_evaluator.py        # Run testcase in SpiderMonkey JS shell
  nss_gtest_evaluator.py       # Run NSS GTest under ASAN
  build_firefox.py             # Build Firefox with mach build
  build_nss.py                 # Build NSS with ASAN
  logs.py                      # Write captured subprocess output to a log dir
  process_output.py            # Stream subprocess stdout/stderr concurrently
  process_runner.py            # Run a subprocess with output written straight to log files
  sanitizer_options.py         # Allowlisted ASAN_OPTIONS / UBSAN_OPTIONS callers may apply to a run
  ignored_signatures/          # FuzzManager crash signatures to suppress
    shutdown_hang_abort.json
tests/                         # Unit tests (mirrors src layout by tool file)
  conftest.py
  fixtures/                    # Real Android ASAN report + a matching Breakpad .sym
  test_android_browser_evaluator.py
  test_android_emulator.py
  test_asan_symbolize.py
  test_browser_evaluator.py
  test_build_firefox.py
  test_build_nss.py
  test_js_shell_evaluator.py
  test_logs.py
  test_mcp_server.py
  test_models.py
  test_nss_gtest_evaluator.py
  test_process_output.py
  test_process_runner.py
  test_sanitizer_options.py
```

## Key Design Patterns

- All tools are **async functions** with plain Python type hints. Parameter
  documentation lives in the function's Google-style `Args:` docstring (used by
  FastMCP/pydantic-ai for tool descriptions). Do **not** use
  `Annotated[T, Field(...)]` on tool parameters.
- All tools return **Pydantic BaseModel** instances defined in `models.py`.
  Exceptions are allowed to bubble (FastMCP surfaces them as `isError=True`):
  tools raise `FileNotFoundError` for missing binaries, etc.
  Do not wrap tool bodies in catch-all `try/except Exception` blocks.
- Every tool writes untruncated logs to a fresh temp directory and returns
  their paths rather than the contents, which the caller owns and must clean
  up. The build tools return a `LogPaths` of stderr/stdout; the evaluators
  return a `CrashLogPaths`, which adds crashdata, so a build never advertises
  a crash field it cannot populate. `browser_evaluator` categorizes the files
  grizzly emitted (`_categorize_logs`); the build tools write their captured
  streams through `logs.write_logs`; the JS shell and NSS gtest evaluators run
  through `process_runner.run`, which points the process's stdout/stderr
  straight at the log files. All are byte-for-byte and never truncated.
  `crashdata` holds crash diagnostics, which is an ASAN/UBSAN report when there
  is one and otherwise the assertion or abort message; it repeats a path already
  listed under stderr or stdout rather than writing a second copy. The JS shell
  puts diagnostics on stderr, while the NSS gtest harness can use either stream,
  so `crashdata` follows whichever carried them.
- `browser_evaluator`'s log destination is deliberately not a parameter: stale
  `log_*.txt` in a caller-supplied directory would be read back as this run's
  crashdata by `_categorize_logs`. Its crash attribution streams those files a
  line at a time (`_scan_lines`) and never holds a whole log in memory. Two
  trade-offs remain: `report_size_limit=0` means grizzly parses whole logs in
  memory when matching ignored signatures — swap in a large finite limit if that
  ever OOMs — and the build tools still buffer a run's entire output in memory
  before writing it, so they bound response size but not peak RAM.
  `build_firefox` is the one that could avoid this: `stream_process_output`
  already hands it each chunk, so it could write as it reads.
- Tools report the subprocess exit status as `exit_code` rather than narrating
  it in prose; a negative value means killed by that signal. `browser_evaluator`
  is the exception and has no `exit_code`: grizzly owns the process, so there is
  no exit status to report.
- A run that hits its time limit is a result, not an error: the evaluators
  return `timed_out: true` with the logs. `timed_out` and `crashed` are
  independent: the JS shell and NSS gtest evaluators still report a crash on a
  timed-out run when the log holds a sanitizer report the process finished
  writing (UBSAN in particular does not halt on error, so a testcase can trip
  it and then hang). They judge a timeout on the report's closing
  `SUMMARY:` line rather than any mention of the sanitizer, since a kill can
  cut a report off mid-stack. The exit code is ignored on a timeout: it is the
  kill signal, not a fault. `browser_evaluator` never reports both, since a
  timed-out browser is aborted and its report is a hang.
- Long-running tools should stream subprocess output through `ctx` when a
  request context is available and capture the output for their return model;
  without a context, they should write output directly to stdout/stderr.
- `browser_evaluator` loads `ignored_signatures/*.json` (FuzzManager format) at
  call time to suppress common noise crashes (e.g. shutdown hangs).
- `android_browser_evaluator` is the same replay loop over grizzly's
  `FenixTarget` (fxpoppet) and reuses `browser_evaluator`'s testcase, prefs
  and crash-attribution helpers; only log categorization differs (fxpoppet's
  raw `log_logcat.txt` goes with stdout, `log_asan.txt`/`log_minidump_*.txt`
  are crashdata). The emulator is never started by the tool: it must be
  running, and the device is chosen by `device_serial`, `ANDROID_SERIAL`, or
  being the only one. Each evaluation holds a flock on a per-serial file so
  two processes cannot drive one device; several agents on one machine each
  get their own emulator from `fx-audit-android-emulator start --count N`
  (all instances `-read-only`, so they can share the AVD). The APK is
  installed only when its sha256 differs from the one recorded on the device.
  Device-side ASAN frames carry no symbols, so crashdata is symbolized on the
  host (`asan_symbolize`) before the result is returned, choosing the Breakpad
  `.sym` whose debug id matches the frame's BuildId; symbolized frames keep
  ASan's `#N 0xADDR in FUNCTION LOCATION` shape so FuzzManager parses them.
- The execution tools (browser/JS shell/NSS gtest/Firefox/NSS build) are also
  exported from `fx_audit_mcp` for direct use (e.g. as pydantic-ai tools).
- `browser_evaluator`, `js_shell_evaluator` and `package_testcase` take
  `asan_options`, merged over the environment's `ASAN_OPTIONS` with the
  caller's keys winning. Only the allocator-shaping options in
  `sanitizer_options.ALLOWED_ASAN_OPTIONS` are accepted: anything that changes
  what is reported, how the process ends, or where the report goes (ffpuppet
  owns `log_path`) is rejected, so a caller can make a freed chunk reclaimable
  but cannot make a crash disappear.
- The same three take `ubsan_options`, merged over `UBSAN_OPTIONS` the same
  way. `sanitizer_options.ALLOWED_UBSAN_OPTIONS` holds one option,
  `fast_unwind_on_fatal`: on a build whose only sanitizer runtime is UBSan's
  (libFuzzer without ASan) a crash is an `UndefinedBehaviorSanitizer: SEGV`
  report, and the default unwinder can fault on an unmapped program counter
  and end that report after its header. Both parameters default to unset and
  then leave the environment untouched.
- Don't introduce thin private wrappers around a public function (or vice
  versa) when one call site does all the work — inline.

## Entry Points

- `fx-audit-mcp` → `fx_audit_mcp.mcp_server:main` (main MCP server: browser/JS shell/NSS/build tools; Android tool when `FIREFOX_APK` is set)
- `fx-audit-build-firefox` → `fx_audit_mcp.build_firefox:main` (CLI for building Firefox)
- `fx-audit-asan-symbolize` → `fx_audit_mcp.asan_symbolize:main` (CLI: symbolize Android ASAN reports)
- `fx-audit-android-emulator` → `fx_audit_mcp.android_emulator:main` (CLI: start/stop/list headless emulators)

## Development

### Setup

```bash
uv sync --group dev
uv run pre-commit install
```

### After Making Changes

```bash
uv run pytest
uv run pre-commit run --all-files
```

### Tooling

- Python 3.12+, managed with `uv`
- Linting + formatting: `ruff` (run via pre-commit)
- Type checking: `mypy --strict` (run via pre-commit)
- Tests: `uv run pytest`
- Versioning: python-semantic-release, conventional commits

### Git / Commits

- Commit messages must follow conventional commit format.
- Never add Co-Authored-By trailers to commits.

### Code Style

#### Formatting

- Don't use dashed-line separator comments (e.g. `# --------`) between sections.

#### Imports

- Function-level imports are only acceptable when absolutely necessary; prefer
  module-level imports.
- Avoid `# noqa` bypasses; fix the underlying issue instead.

#### State

- Avoid mutable module-level globals paired with `global`. Use
  `@functools.cache` / `@functools.lru_cache` on loaders; clear via
  `loader.cache_clear()` in tests.

#### File Layout

Files must follow this top-to-bottom order:

1. Imports (isort sub-order: stdlib → third-party → local)
2. `__all__` (if present)
3. Type aliases, TypeVar, Protocol
4. Constants (`ALL_CAPS` module-level)
5. Exceptions (custom exception classes)
6. Classes (dataclasses first, then general)
7. Private functions (`_foo`)
8. Public functions

### Testing

#### Structure

- Tests live in `tests/`, named `test_<module_stem>.py`.
- Use `conftest.py` for shared fixtures (`anyio_backend`, `js_binary`,
  `firefox_dir`).
- Multi-line test data (ASAN reports, source snippets) go in a `fixtures/`
  subdirectory as flat files, not inline strings.

#### Style

- Test docstrings: short, describe the behaviour under test.
- Use `pytest-mock` where possible.
- When using `mocker`, import `MagicMock` / `AsyncMock` from `unittest.mock`
  for type annotations — don't downgrade to `Any`.
- Use `@pytest.mark.parametrize` to share assertions across multiple inputs.

#### Coverage

- Each test covers a distinct scenario; don't duplicate existing test logic.
- Don't write tautological tests (no round-trip assertions, no library
  behaviour checks).
- Adding a new tool function requires corresponding tests.

### Adding a New Ignored Signature

Drop a JSON file in `src/fx_audit_mcp/ignored_signatures/`. It must follow
the FuzzManager `CrashSignature` schema (see `shutdown_hang_abort.json` for an
example). Signatures are loaded at call time by `browser_evaluator`, so no code
changes are required.
