"""Tests for the allowlisted ASAN_OPTIONS and UBSAN_OPTIONS merges."""

import pytest

from fx_audit_mcp.sanitizer_options import (
    ALLOWED_ASAN_OPTIONS,
    ALLOWED_UBSAN_OPTIONS,
    asan_options_env,
    ubsan_options_env,
)


def test_no_options_leaves_the_environment_alone() -> None:
    """An empty request returns None so the caller sets nothing."""
    assert asan_options_env(None, "detect_leaks=0") is None
    assert asan_options_env({}, None) is None


def test_caller_values_win_and_existing_keys_are_kept() -> None:
    """Named keys are overwritten; everything else in the environment survives."""
    merged = asan_options_env(
        {"quarantine_size_mb": 0, "detect_stack_use_after_return": False},
        "detect_leaks=0:quarantine_size_mb=256",
    )
    assert merged is not None
    assert set(merged.split(":")) == {
        "detect_leaks=0",
        "quarantine_size_mb=0",
        "detect_stack_use_after_return=0",
    }


@pytest.mark.parametrize("option", ["log_path", "halt_on_error", "exitcode"])
def test_reporting_and_termination_options_are_rejected(option: str) -> None:
    """Options that change what a report means are refused by name."""
    assert option not in ALLOWED_ASAN_OPTIONS
    with pytest.raises(ValueError, match=f"not allowed: {option}"):
        asan_options_env({option: "1"})


@pytest.mark.parametrize("value", ["/tmp/x", "a:b", "1 2", ""])
def test_malformed_values_are_rejected(value: str) -> None:
    """A path, a separator or an empty value never reaches the option string."""
    with pytest.raises(ValueError, match="malformed value"):
        asan_options_env({"redzone": value})


def test_ubsan_unwinder_option_is_merged_over_existing() -> None:
    """The unwinder option joins the UBSAN_OPTIONS already in force."""
    merged = ubsan_options_env({"fast_unwind_on_fatal": True}, "print_stacktrace=1")
    assert merged is not None
    assert set(merged.split(":")) == {"print_stacktrace=1", "fast_unwind_on_fatal=1"}


@pytest.mark.parametrize(
    "option", ["log_path", "halt_on_error", "handle_segv", "quarantine_size_mb"]
)
def test_ubsan_options_beyond_the_unwinder_are_rejected(option: str) -> None:
    """Reporting options, and the ASAN allowlist, do not carry over to UBSAN."""
    assert option not in ALLOWED_UBSAN_OPTIONS
    with pytest.raises(ValueError, match=f"UBSAN options not allowed: {option}"):
        ubsan_options_env({option: "1"})


@pytest.mark.parametrize(
    ("value", "written"),
    [(True, "1"), (1, "1"), ("yes", "1"), (False, "0"), (0, "0"), ("false", "0")],
)
def test_ubsan_unwinder_option_is_written_as_one_or_zero(
    value: str | int | bool, written: str
) -> None:
    """Every boolean spelling the runtime parses reaches it as 1 or 0."""
    merged = ubsan_options_env({"fast_unwind_on_fatal": value})
    assert merged == f"fast_unwind_on_fatal={written}"


@pytest.mark.parametrize("value", ["invalid", "True", 2, "on"])
def test_ubsan_unwinder_option_refuses_a_non_boolean(value: str | int) -> None:
    """A value the runtime would exit on while parsing its flags is refused."""
    with pytest.raises(ValueError, match="fast_unwind_on_fatal takes a boolean"):
        ubsan_options_env({"fast_unwind_on_fatal": value})
