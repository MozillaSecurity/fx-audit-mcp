"""Crash-log bucketing and process attribution, shared by both evaluators.

`browser_evaluator` and `felt_browser_evaluator` build the same
`BrowserCrashInfo` from different runners, and the part that turns a
directory of logs into "what crashed, and in which process" is identical.
It lived in `browser_evaluator`, so the Felt evaluator reached across the
package boundary for private names, importing them inside a function body
to keep grizzly off its module scope. None of this needs grizzly, so it
lives here and both callers import it the ordinary way.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from .models import CrashLogPaths

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence


_ASAN_PID_RE = re.compile(r"==(\d+)==ERROR:")


# One whole ChildProcessLifecycle record, anchored at the start of its line.
#
# Anchoring and the wrapper allowlist are hardening, NOT a boundary. MOZ_LOG
# applies no escaping to a console message, so a newline inside page-authored
# text puts the remainder of that text at column 0 -- real examples sit in the
# reference corpus, where a JavaScript warning's stack frames each start a
# line. A page can therefore emit a line that looks exactly like a lifecycle
# record. See _extract_parent_pids and _extract_child_ptypes for the two
# corroborations that close the reachable attacks, and the module docstring
# for the residual risk.
#
# The three permitted prefixes are the harness's own wrappers, measured across
# 7472 real records: bare, the `[pid=N] ` form this repo's own Felt
# demultiplexer emits, and the Felt console re-emitting the spawned browser.
#
# `[^\]]*` for the type rather than `.*`, which ran to the last `]` on the
# line.
_CHILD_LAUNCH_RE = re.compile(
    r'(?:\[pid=\d+\] )?(?:console\.error: FeltBrowser: "\[\d+\]: )?'
    r"\[Parent (\d+): [^\]]*\]: I/ChildProcessLifecycle "
    r"(\+\+|--)PROCESS \[pid = (\d+)\] \[childID = \d+\] \[type = ([^\]]*)\]"
)


_PTYPE_TO_FIELD_MAP: dict[str, str] = {
    "tab": "crashed_content",
    "gpu": "crashed_gpu",
    "rdd": "crashed_rdd",
    "gmplugin": "crashed_gmp",
    "socket": "crashed_socket",
    "utility": "crashed_utility",
}


def _scan_lines(log_paths: list[str]) -> Iterator[str]:
    """Yield every line of each file in *log_paths*, in path order.

    Logs are untruncated and can be arbitrarily large, so they are streamed a
    line at a time and never held in memory whole. Scanning at line granularity
    loses nothing: both patterns matched against these lines
    (``==<pid>==ERROR:`` and the ``++PROCESS`` launch record) are emitted on a
    single line, so no match can straddle a line boundary.

    Args:
        log_paths: Paths of the log files to read, in the order to read them.

    Yields:
        Each line of each file, decoded as UTF-8 with replacement for invalid
        sequences.
    """
    for path in log_paths:
        with Path(path).open(encoding="utf-8", errors="replace") as log_file:
            yield from log_file


def _extract_crash_pids(log_paths: list[str]) -> list[int]:
    """Extract the PIDs of all crashing processes from ASAN output.

    Args:
        log_paths: Paths of the crashdata logs holding the ASAN output.

    Returns:
        PIDs of the crashing processes, in report order. Empty if no ASAN PID
        marker is present.
    """
    return [
        int(match.group(1))
        for line in _scan_lines(log_paths)
        for match in _ASAN_PID_RE.finditer(line)
    ]


def _extract_child_ptypes(log_paths: list[str]) -> dict[int, str]:
    """Map each launched child PID to its GeckoProcessType.

    Reads the ChildProcessLifecycle records the parent emits (enabled via the
    MOZ_LOG modules the evaluators set). A PID that carries no launch record
    is absent from the mapping - the parent is never launched as a child, and
    a record is missing when the parent died before flushing it.

    Args:
        log_paths: Paths of the logs captured during the run. Pass every
            stream: Gecko routes these through MOZ_LOG; whichever stream the
            harness captured them on, both are scanned.

    Returns:
        Mapping of child PID to process type (e.g. "tab", "gpu"). A PID can be
        reused, so the last launch wins.
    """
    types: dict[int, str] = {}
    live: set[int] = set()
    for line in _scan_lines(log_paths):
        match = _CHILD_LAUNCH_RE.match(line)
        if not match:
            continue
        pid = int(match.group(3))
        if match.group(2) == "--":
            live.discard(pid)
            continue
        # A pid is only (re)typed while it is not already live. Genuine reuse
        # is preceded by the --PROCESS record for the previous occupant, so
        # it still wins; a second ++PROCESS for a pid with no exit in between
        # does not. Plain last-wins let page-authored text, which can only be
        # appended after the genuine record, retype the page's own pid to a
        # flagless type ("vr") and turn a real content crash into "crashed in
        # none of these processes".
        if pid not in live:
            types[pid] = match.group(4)
            live.add(pid)
    return types


_LOG_CHILD_PREFIX_RE = re.compile(r"^(?:\[pid=\d+\] )?\[Child (\d+):")


def _extract_child_prefix_pids(log_paths: list[str]) -> set[int]:
    """PIDs that ever logged under a `[Child N:` MOZ_LOG prefix.

    A Firefox parent never logs as `Child`, so this set can only contain
    child processes. It is used to reject a forged parent: page-authored text
    can start a line (MOZ_LOG does not escape console messages), but the
    message carrying the forgery is itself emitted by the page's own content
    process, which has logged as `Child` -- so a page cannot nominate itself
    as a parent without contradicting its own prefix.

    Measured over 324 corpus directories: zero overlap between launch-record
    parent pids and `[Child N:` prefix pids, so this costs no real
    attribution.

    Args:
        log_paths: Paths of the logs captured during the run.

    Returns:
        The set of PIDs seen under a child prefix.
    """
    return {
        int(match.group(1))
        for line in _scan_lines(log_paths)
        if (match := _LOG_CHILD_PREFIX_RE.match(line))
    }


def _extract_parent_pids(log_paths: list[str]) -> set[int]:
    """PIDs that emitted a ChildProcessLifecycle record, i.e. are parents.

    A single run's logs can contain more than one Firefox parent: the Felt
    evaluator launches the sign-in UI, and the browser under test is a second
    parent spawned by it. Taking the pid from the MOZ_LOG prefix of each
    launch record identifies every one of them, including the parent the
    harness never held a handle to.

    Args:
        log_paths: Paths of the logs captured during the run.

    Returns:
        The set of parent PIDs seen. Empty when the logs carry no launch
        records, which leaves attribution exactly as unresolved as before.
    """
    return {
        int(match.group(1))
        for line in _scan_lines(log_paths)
        if (match := _CHILD_LAUNCH_RE.match(line))
    }


def _crashed_process_fields(
    log_paths: CrashLogPaths,
    parent_pid: int | None,
    *,
    streams: Sequence[Literal["stdout", "stderr"]] = ("stderr",),
    infer_parents: bool = False,
) -> dict[str, bool | None]:
    """Determine which process a crash occurred in.

    The two callers have different evidence, so they ask for different
    attribution. Grizzly hands `browser_evaluator` the parent pid from
    FFpuppet's own process handle: that is authoritative, and a parsed
    lifecycle record must not be allowed to name some other pid as the
    parent, so it takes the defaults and scans only the stream it has always
    scanned. The Felt evaluator holds no handle on the browser under test --
    the Felt UI spawns it -- and its stderr logs are empty, so it opts into
    both streams and into recovering parents from the logs.

    Args:
        log_paths: Log files captured for the crash. The ASAN PIDs are read
            from the crashdata logs and resolved against the
            ChildProcessLifecycle records found in *streams*.
        parent_pid: PID of the Firefox parent process, or None when the caller
            does not know it.
        streams: Which captured streams hold the lifecycle records. Gecko
            routes MOZ_LOG onto stdout, so a caller that captures it there
            must say so; the default is stderr alone, where grizzly's
            FFpuppet target puts them.
        infer_parents: Recover parent pids from the MOZ_LOG prefix of the
            launch records, in addition to *parent_pid*. Needed when the
            caller cannot know every parent -- a Felt run has two, and the
            one that matters was never launched by the harness. Leave it off
            when the caller already knows the parent, since a log line is
            page-influenced and the pid it carries is then a downgrade.

    Returns:
        The BrowserCrashInfo process flags. Multiple processes can crash in a
        single run, so more than one flag can be True. A parent-only crash
        reports every child process flag as False. Child flags are only False
        once every crashing PID has been attributed: any PID that is neither
        the parent nor carries a launch record leaves the unidentified child
        flags None, so an unresolved crash is not reported as having happened
        in none of these processes -- and leaves crashed_parent None too when
        the parent set was inferred rather than supplied, since the unplaced
        pid may be a parent whose own launch record was never written. When
        crashdata carries no ASAN PID marker at all, every flag is None.
    """
    crash_pids = _extract_crash_pids(log_paths.crashdata)
    if not crash_pids:
        return dict.fromkeys(("crashed_parent", *_PTYPE_TO_FIELD_MAP.values()), None)

    pfields: dict[str, bool | None] = dict.fromkeys(
        ("crashed_parent", *_PTYPE_TO_FIELD_MAP.values()), False
    )
    if parent_pid is None:
        pfields["crashed_parent"] = None

    # The harness's own derived logs are excluded: log_stdout_requests.txt is
    # a verbatim transcript of attacker-chosen request lines, and
    # log_stdout_session.txt echoes caller-supplied strings.
    lifecycle_logs = [
        path
        for stream in streams
        for path in getattr(log_paths, stream)
        if not path.endswith(("_requests.txt", "_session.txt"))
    ]
    child_ptypes = _extract_child_ptypes(lifecycle_logs)
    parent_pids: set[int] = set()
    if infer_parents:
        # A pid that logged as Child is not a parent, whatever a launch record
        # claims. This is what stops a page promoting its own content crash to
        # a parent crash, since anchoring alone cannot (see _CHILD_LAUNCH_RE).
        parent_pids = _extract_parent_pids(lifecycle_logs) - _extract_child_prefix_pids(
            lifecycle_logs
        )
    if parent_pid is not None:
        parent_pids.add(parent_pid)
    if parent_pids:
        pfields["crashed_parent"] = False
    for crash_pid in crash_pids:
        if crash_pid in parent_pids:
            pfields["crashed_parent"] = True
            continue

        crash_ptype = child_ptypes.get(crash_pid)
        if pfield_name := _PTYPE_TO_FIELD_MAP.get(crash_ptype or ""):
            pfields[pfield_name] = True
            continue

        # Resolved type without a flag of its own (e.g. "vr", "forkserver"):
        # not reportable, but it still rules the tracked types out.
        if crash_ptype:
            continue

        # Unattributable PID: keep what was positively identified, but reset
        # the other child flags to None rather than ruling them out.
        for pfield_name in _PTYPE_TO_FIELD_MAP.values():
            pfields[pfield_name] = pfields[pfield_name] or None
        # And the parent flag too, when the parent set was *inferred* from the
        # logs rather than supplied by the caller. An unidentified pid may be
        # a parent whose own launch record never got written -- a browser that
        # died during startup emits none. Saying False there would be a
        # confident negative about the one pid this function just admitted it
        # cannot place. A caller-supplied parent_pid is authoritative, so the
        # negative stands in that case.
        if parent_pid is None and infer_parents:
            pfields["crashed_parent"] = pfields["crashed_parent"] or None

    return pfields


def _categorize_logs(log_dir: Path) -> CrashLogPaths:
    """Categorize the log_* files in *log_dir* into stderr/stdout/crashdata.

    Args:
        log_dir: Directory containing the log_* files emitted by grizzly or,
            for the Felt evaluator, written directly.

    Returns:
        CrashLogPaths holding the absolute path of every matched file, sorted
        within each category. Categories with no matching file are empty.
    """
    paths: dict[str, list[str]] = {"stderr": [], "stdout": [], "crashdata": []}

    # `log_*`, not `log_*.txt`. ASAN appends `.<pid>` to its `log_path`, so the
    # Felt evaluator's reports land as `log_ffp_asan.15924` and a `.txt` glob
    # never saw them: `crashdata` came back empty, `_extract_crash_pids` found
    # no pids, and `crashed=bool(crash_pids)` was therefore False for every
    # run ever made. `_wait_for_crash` in the Felt evaluator globs
    # `log_ffp_asan*` and so always saw them, which is why hang detection
    # worked while crash reporting did not.
    for path in sorted(log_dir.glob("log_*")):
        if not path.is_file():
            continue
        log_name = path.name.lower()
        if "stderr" in log_name or "console" in log_name:
            # The Felt console's log is written on every run, crash or not, and
            # the catch-all below would file it as crash data -- which made
            # `crashed` true for every clean Felt run. It is console output, so
            # it belongs with stderr.
            paths["stderr"].append(str(path))
        elif "stdout" in log_name:
            paths["stdout"].append(str(path))
        else:
            paths["crashdata"].append(str(path))

    return CrashLogPaths(**paths)
