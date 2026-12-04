#!/usr/bin/env python3
"""Minimal Marionette client: just enough to drive the Felt sign-in form.

Deliberately not `marionette_driver`. That package lives in the Firefox tree
and pulls mozrunner/mozprofile with it; this needs four commands, and the wire
protocol is small enough that a self-contained implementation is cheaper to
carry than the dependency.

Protocol: length-prefixed JSON over TCP -- `<len>:<json>` where the payload is
`[type, msgid, name, params]`. The server sends a handshake object first.
"""

from __future__ import annotations

import contextlib
import json
import socket
import time


class Marionette:
    """Send commands over Marionette, Firefox's browser automation protocol.

    The evaluator uses a separate connection for the enterprise sign-in
    window and the browser that starts after sign-in.
    """

    def __init__(self, port: int, host: str = "127.0.0.1", timeout: float = 60.0):
        """Configure a Marionette client without opening a connection.

        Args:
            port: Port where the browser listens for Marionette.
            host: Hostname or address of the browser.
            timeout: Timeout in seconds for connection and socket operations.
        """
        self.host, self.port, self.timeout = host, port, timeout
        self.sock: socket.socket | None = None
        self._msgid = 0
        self._buf = b""

    # -- wire ------------------------------------------------------------

    def _recv_packet(self) -> object:
        """Read one length-prefixed JSON packet from the browser.

        The reader uses the length prefix to collect a complete message before
        decoding it. Extra bytes stay buffered so one socket read can supply
        more than one message.

        Returns:
            The decoded handshake or protocol response.

        Raises:
            ConnectionError: The browser closes the connection before the packet
                is complete.
        """
        assert self.sock
        while b":" not in self._buf:
            chunk = self.sock.recv(8192)
            if not chunk:
                raise ConnectionError("marionette closed the connection")
            self._buf += chunk
        length, _, rest = self._buf.partition(b":")
        n = int(length)
        while len(rest) < n:
            chunk = self.sock.recv(8192)
            if not chunk:
                raise ConnectionError("marionette closed mid-packet")
            rest += chunk
        self._buf = rest[n:]
        # The handshake is an object and a response is a 4-element array, so
        # the packet type is only known to the caller.
        packet: object = json.loads(rest[:n])
        return packet

    def _send(self, name: str, params: dict[str, object] | None = None) -> object:
        """Send a command and wait for its matching Marionette response.

        The client tags each request with a message ID so it can return the
        result associated with that command and skip unrelated messages.

        Args:
            name: Marionette command name.
            params: Optional command arguments to send with the request.

        Returns:
            The result field returned for the command.

        Raises:
            RuntimeError: The browser reports a command error.
        """
        assert self.sock
        self._msgid += 1
        payload = json.dumps([0, self._msgid, name, params or {}]).encode()
        self.sock.sendall(str(len(payload)).encode() + b":" + payload)
        while True:
            pkt = self._recv_packet()
            # Responses are [1, msgid, error, result]
            if isinstance(pkt, list) and len(pkt) == 4 and pkt[1] == self._msgid:
                _, _, err, result = pkt
                if err:
                    raise RuntimeError(f"{name} failed: {err}")
                return result

    # -- session ---------------------------------------------------------

    def connect(self, attempts: int = 30) -> object:
        """Open a Marionette socket and read the browser's handshake.

        The client pauses between failed connection or handshake attempts to
        give Firefox time to start listening.

        Args:
            attempts: Maximum number of connection attempts.

        Returns:
            The decoded Marionette handshake.

        Raises:
            ConnectionError: All connection attempts fail.
        """
        last: Exception | None = None
        for _ in range(attempts):
            try:
                s = socket.create_connection(
                    (self.host, self.port), timeout=self.timeout
                )
                s.settimeout(self.timeout)
                self.sock = s
                return self._recv_packet()
            except OSError as exc:  # not listening yet
                last = exc
                time.sleep(1)
        raise ConnectionError(f"could not reach marionette on {self.port}: {last}")

    def new_session(self) -> object:
        """Start the browser session required to send automation commands.

        Returns:
            The session information returned by the browser.
        """
        return self._send("WebDriver:NewSession", {"strictFileInteractability": False})

    def set_context(self, context: str) -> None:
        """Select whether later commands target the browser interface or its page.

        Args:
            context: Marionette context, such as "chrome" for browser UI or
                "content" for the page.
        """
        self._send("Marionette:SetContext", {"value": context})

    def execute_script(self, script: str, args: list[object] | None = None) -> object:
        """Execute JavaScript in the current Marionette context.

        Args:
            script: JavaScript source to execute.
            args: Optional positional arguments made available to the script.

        Returns:
            The result field returned by Marionette for script execution.
        """
        return self._send(
            "WebDriver:ExecuteScript", {"script": script, "args": args or []}
        )

    def get_page_source(self) -> object:
        """Request the source of the current document from Marionette.

        Returns:
            The result field containing the document source.
        """
        return self._send("WebDriver:GetPageSource")

    def close(self) -> None:
        """Ask the browser to quit and close the Marionette socket.

        The client closes the local socket even if sending the quit command
        or reading its response fails.
        """
        if self.sock:
            with contextlib.suppress(Exception):
                self._send("Marionette:Quit", {"flags": ["eForceQuit"]})
            self.sock.close()
            self.sock = None
