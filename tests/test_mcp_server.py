"""Tests for mcp_server.py."""

import inspect

import pytest
from pytest_mock import MockerFixture

from fx_audit_mcp.browser_evaluator import browser_evaluator
from fx_audit_mcp.mcp_server import (
    DIFFERENTIAL_ENV,
    FELT_ENV,
    create_server,
    main,
    mcp,
)

EXPECTED_TOOLS = {
    "browser_evaluator",
    "package_testcase",
    "js_shell_evaluator",
    "build_firefox",
    "build_nss",
    "nss_gtest_evaluator",
}


@pytest.mark.anyio
async def test_all_tools_registered(monkeypatch: pytest.MonkeyPatch) -> None:
    """All unconditional tools are registered; the opt-in ones are not."""
    monkeypatch.delenv(DIFFERENTIAL_ENV, raising=False)
    monkeypatch.delenv(FELT_ENV, raising=False)
    registered = {t.name for t in await create_server().list_tools()}
    assert registered == EXPECTED_TOOLS


@pytest.mark.anyio
async def test_differential_tool_registered_when_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DIFFERENTIAL_ENV set to a non-empty value registers the differential tool."""
    monkeypatch.delenv(FELT_ENV, raising=False)
    monkeypatch.setenv(DIFFERENTIAL_ENV, "1")
    registered = {t.name for t in await create_server().list_tools()}
    assert registered == EXPECTED_TOOLS | {"js_shell_differential_evaluator"}


class TestBrowserEvaluatorSchema:
    @pytest.mark.anyio
    async def test_docstring_prose_preserved_in_mcp_schema(self) -> None:
        """Verify the browser_evaluator prose docstring appears in the MCP schema."""
        assert browser_evaluator.__doc__ is not None
        # cleandoc to normalize indentation: Python 3.13 strips common leading
        # whitespace from __doc__ at compile time (PEP 257), 3.12 does not.
        prose = (
            inspect.cleandoc(browser_evaluator.__doc__)
            .split("Args:", maxsplit=1)[0]
            .strip()
        )
        tool = await mcp.get_tool("browser_evaluator")
        assert tool is not None
        description: str = tool.to_mcp_tool().model_dump()["description"]
        assert prose == description

    @pytest.mark.anyio
    async def test_enable_sandbox_is_optional_bool(self) -> None:
        """enable_sandbox is exposed as an optional boolean defaulting to off."""
        tool = await mcp.get_tool("browser_evaluator")
        assert tool is not None
        schema = tool.to_mcp_tool().model_dump()["inputSchema"]
        assert "enable_sandbox" not in schema["required"]
        param = schema["properties"]["enable_sandbox"]
        assert param["type"] == "boolean"
        assert param["default"] is False
        assert param["description"]

    @pytest.mark.anyio
    async def test_log_destination_is_not_caller_controlled(self) -> None:
        """The log directory is always a fresh temp dir, never a caller input.

        A caller-supplied destination could hold stale log_*.txt from an
        earlier run, which would be read back as this run's crashdata.
        """
        tool = await mcp.get_tool("browser_evaluator")
        assert tool is not None
        schema = tool.to_mcp_tool().model_dump()["inputSchema"]
        assert "log_path" not in schema["properties"]

    @pytest.mark.anyio
    async def test_file_paths_and_entry_point_are_required(self) -> None:
        """Testcase files are a required name -> source path map."""
        tool = await mcp.get_tool("browser_evaluator")
        assert tool is not None
        schema = tool.to_mcp_tool().model_dump()["inputSchema"]
        assert {"file_paths", "entry_point"} <= set(schema["required"])
        param = schema["properties"]["file_paths"]
        assert param["type"] == "object"
        assert param["additionalProperties"]["format"] == "path"
        assert param["description"]
        assert schema["properties"]["entry_point"]["type"] == "string"
        assert schema["properties"]["entry_point"]["description"]


def test_keyboard_interrupt_exits_zero(mocker: MockerFixture) -> None:
    """KeyboardInterrupt causes main() to exit 0."""
    mocker.patch("fx_audit_mcp.mcp_server.mcp.run", side_effect=KeyboardInterrupt)
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code == 0


def test_unexpected_exception_exits_nonzero(
    mocker: MockerFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Unexpected exceptions cause main() to exit 1 with an error message."""
    mocker.patch("fx_audit_mcp.mcp_server.mcp.run", side_effect=RuntimeError("boom"))
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code == 1
    assert "boom" in capsys.readouterr().err


@pytest.mark.anyio
async def test_felt_tool_registered_when_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FELT_ENV set to a non-empty value registers the Felt evaluator.

    Off by default because it needs an enterprise build and the fork's
    checkout: on a mozilla-central setup it is only ever a tool that refuses.
    """
    monkeypatch.delenv(DIFFERENTIAL_ENV, raising=False)
    monkeypatch.setenv(FELT_ENV, "1")
    registered = {t.name for t in await create_server().list_tools()}
    assert registered == EXPECTED_TOOLS | {"felt_browser_evaluator"}


@pytest.mark.anyio
async def test_an_empty_felt_value_does_not_register(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Same convention as DIFFERENTIAL_ENV: non-empty, not merely present."""
    monkeypatch.delenv(DIFFERENTIAL_ENV, raising=False)
    monkeypatch.setenv(FELT_ENV, "")
    registered = {t.name for t in await create_server().list_tools()}
    assert "felt_browser_evaluator" not in registered
