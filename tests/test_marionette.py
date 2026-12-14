"""Tests for felt/marionette.py.

The wire protocol is `<len>:<json>` and the framing is the part that can be
got wrong: a packet can arrive split across reads, several can arrive in one,
and a response has to be matched to the request that asked for it. None of
that needs a browser, so all of it is tested against a fake socket.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from fx_audit_mcp.felt.marionette import Marionette


def framed(payload: object) -> bytes:
    """Encode `payload` the way a Marionette server would."""
    body = json.dumps(payload).encode()
    return str(len(body)).encode() + b":" + body


class FakeSocket:
    """A socket that replays canned bytes and records what was sent."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = list(chunks)
        self.sent: list[bytes] = []
        self.closed = False

    def recv(self, _n: int) -> bytes:
        return self._chunks.pop(0) if self._chunks else b""

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)

    def settimeout(self, _t: float) -> None:
        pass

    def close(self) -> None:
        self.closed = True


def attached(chunks: list[bytes]) -> tuple[Marionette, FakeSocket]:
    """A Marionette already holding a fake socket, skipping connect()."""
    m = Marionette(port=1)
    sock = FakeSocket(chunks)
    m.sock = sock  # type: ignore[assignment]
    return m, sock


class TestFraming:
    def test_a_packet_split_across_reads_is_reassembled(self) -> None:
        """TCP does not preserve message boundaries, so this must not assume it."""
        whole = framed([1, 1, None, "<html>"])
        m, _ = attached([whole[:3], whole[3:7], whole[7:]])
        assert m.get_page_source() == "<html>"

    def test_two_packets_in_one_read_are_not_merged(self) -> None:
        """The leftover bytes must stay buffered for the next call."""
        m, _ = attached(
            [framed([1, 1, None, "first"]) + framed([1, 2, None, "second"])]
        )
        assert m.get_page_source() == "first"
        assert m.get_page_source() == "second"

    def test_a_closed_connection_raises_rather_than_hanging(self) -> None:
        m, _ = attached([b""])
        with pytest.raises(ConnectionError, match="closed the connection"):
            m.get_page_source()

    def test_a_truncated_packet_raises(self) -> None:
        """The length prefix arrived but the body never did."""
        m, _ = attached([b"40:{", b""])
        with pytest.raises(ConnectionError, match="closed mid-packet"):
            m.get_page_source()


class TestSend:
    def test_the_request_is_framed_and_numbered(self) -> None:
        m, sock = attached([framed([1, 1, None, "<html>"])])
        assert m.get_page_source() == "<html>"
        length, _, body = sock.sent[0].partition(b":")
        assert int(length) == len(body)
        assert json.loads(body) == [0, 1, "WebDriver:GetPageSource", {}]

    def test_an_error_in_the_response_raises(self) -> None:
        m, _ = attached([framed([1, 1, {"error": "no such window"}, None])])
        with pytest.raises(RuntimeError, match="no such window"):
            m.execute_script("return 1;")

    def test_a_response_for_another_message_is_skipped(self) -> None:
        """Marionette emits unsolicited packets; only our msgid answers us."""
        m, _ = attached(
            [
                framed({"unsolicited": True}),
                framed([1, 99, None, "not ours"]),
                framed([1, 1, None, "ours"]),
            ]
        )
        assert m.get_page_source() == "ours"

    def test_msgid_increments_per_request(self) -> None:
        m, sock = attached([framed([1, 1, None, "a"]), framed([1, 2, None, "b"])])
        m.get_page_source()
        m.get_page_source()
        ids = [json.loads(s.partition(b":")[2])[1] for s in sock.sent]
        assert ids == [1, 2]


class TestSession:
    def test_connect_returns_the_handshake(self, mocker: Any) -> None:
        sock = FakeSocket([framed({"applicationType": "gecko"})])
        mocker.patch("socket.create_connection", return_value=sock)
        assert Marionette(port=1).connect() == {"applicationType": "gecko"}

    def test_connect_retries_a_server_that_is_not_listening_yet(
        self, mocker: Any
    ) -> None:
        """The browser is still starting when this first runs."""
        sock = FakeSocket([framed({"applicationType": "gecko"})])
        create = mocker.patch(
            "socket.create_connection", side_effect=[OSError("refused"), sock]
        )
        mocker.patch("time.sleep")
        Marionette(port=1).connect(attempts=5)
        assert create.call_count == 2

    def test_connect_gives_up_and_names_the_port(self, mocker: Any) -> None:
        mocker.patch("socket.create_connection", side_effect=OSError("refused"))
        mocker.patch("time.sleep")
        with pytest.raises(ConnectionError, match="could not reach marionette on 4321"):
            Marionette(port=4321).connect(attempts=2)

    def test_execute_script_passes_script_and_args(self) -> None:
        m, sock = attached([framed([1, 1, None, {"value": 7}])])
        assert m.execute_script("return 7;", ["a"]) == {"value": 7}
        params = json.loads(sock.sent[0].partition(b":")[2])[3]
        assert params == {"script": "return 7;", "args": ["a"]}

    def test_execute_script_defaults_args_to_empty(self) -> None:
        m, sock = attached([framed([1, 1, None, None])])
        m.execute_script("return 1;")
        assert json.loads(sock.sent[0].partition(b":")[2])[3]["args"] == []

    def test_set_context_sends_the_value(self) -> None:
        m, sock = attached([framed([1, 1, None, None])])
        m.set_context("chrome")
        params = json.loads(sock.sent[0].partition(b":")[2])[3]
        assert params == {"value": "chrome"}

    def test_get_page_source_takes_no_params(self) -> None:
        m, sock = attached([framed([1, 1, None, "<html>"])])
        assert m.get_page_source() == "<html>"
        assert json.loads(sock.sent[0].partition(b":")[2])[3] == {}


class TestClose:
    def test_close_quits_then_closes_the_socket(self) -> None:
        m, sock = attached([framed([1, 1, None, None])])
        m.close()
        assert sock.closed
        assert m.sock is None
        assert b"Marionette:Quit" in sock.sent[0]

    def test_close_survives_a_browser_that_is_already_gone(self) -> None:
        """Quit fails on a dead browser; the socket still has to be released."""
        m, sock = attached([b""])  # recv returns nothing -> _send raises
        m.close()
        assert sock.closed
        assert m.sock is None

    def test_close_is_safe_without_a_socket(self) -> None:
        Marionette(port=1).close()


class TestNewSession:
    def test_it_disables_strict_file_interactability(self) -> None:
        """Set so the sign-in form can be driven without a file picker."""
        m, sock = attached([framed([1, 1, None, {"sessionId": "s"}])])
        assert m.new_session() == {"sessionId": "s"}
        params = json.loads(sock.sent[0].partition(b":")[2])[3]
        assert params == {"strictFileInteractability": False}
