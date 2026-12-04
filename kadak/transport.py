"""SSH transport: embedded server, outbound client and bidirectional sessions.

Security properties enforced here:

* the only SSH subsystem exposed is ``kadak`` (no shell, no PTY, no forwarding);
* clients are authenticated by public key and must be pinned in ``peers.json``;
* the client verifies the server's Ed25519 host key *before* authenticating;
* a mismatch aborts the connection immediately (MITM protection).
"""

from __future__ import annotations

import socket
import threading
from typing import Protocol, runtime_checkable

import paramiko

from .config import SUBSYSTEM, Peer, Store
from .identity import Identity, fingerprint_for_key, public_key_line, short_fingerprint
from .protocol import (
    BYE,
    HELLO,
    TEXT,
    ProtocolError,
    encode,
    make_bye,
    make_hello,
    make_text,
    receive,
)

USERNAME = "kadak"


def _close_transport(transport: paramiko.Transport) -> None:
    try:
        transport.close()
    except (OSError, EOFError, paramiko.SSHException):
        pass


class SessionError(Exception):
    pass


class SecurityError(SessionError):
    pass


@runtime_checkable
class SessionEvents(Protocol):
    def session_opened(self, session: "PeerSession") -> None: ...

    def message_received(self, session: "PeerSession", text: str) -> None: ...

    def session_closed(self, session: "PeerSession", reason: str) -> None: ...

    def transport_error(self, session: "PeerSession | None", reason: str) -> None: ...


class PeerSession:
    """One authenticated, in-memory, bidirectional SSH channel."""

    def __init__(
        self,
        channel: paramiko.Channel,
        transport: paramiko.Transport,
        fingerprint: str,
        alias: str,
        display_name: str,
        events: SessionEvents,
        *,
        outbound: bool,
        my_fingerprint: str = "",
    ) -> None:
        self.channel = channel
        self.transport = transport
        self.fingerprint = fingerprint
        self.alias = alias
        self.display_name = display_name
        self.events = events
        self.outbound = outbound
        self.my_fingerprint = my_fingerprint
        self.closed = threading.Event()
        self._send_lock = threading.Lock()
        self._thread: threading.Thread | None = None

    @property
    def short_id(self) -> str:
        return short_fingerprint(self.fingerprint)

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self.run, name=f"kadak-session-{self.short_id}", daemon=True
        )
        self._thread.start()

    def _send(self, message: object) -> None:
        data = encode(message)
        with self._send_lock:
            if self.closed.is_set():
                raise SessionError("session is closed")
            sent = 0
            while sent < len(data):
                written = self.channel.send(data[sent:])
                if written <= 0:
                    raise SessionError("channel is closed")
                sent += written

    def send_text(self, text: str) -> None:
        self._send(make_text(text, sender=self.my_fingerprint))

    def run(self) -> None:
        """Blocking read loop. Calls event callbacks; never persists messages."""
        reason = "connection closed"
        try:
            self._send(make_hello(sender=self.my_fingerprint))
            while not self.closed.is_set():
                message = receive(self.channel)
                if message is None:
                    break
                if message.type == HELLO:
                    if message.sender and message.sender != self.fingerprint:
                        raise SecurityError("peer identity mismatch")
                    continue
                if message.type == TEXT:
                    if message.sender and message.sender != self.fingerprint:
                        raise SecurityError("peer identity mismatch")
                    self.events.message_received(self, message.text)
                elif message.type == BYE:
                    reason = "peer left"
                    break
        except SecurityError as exc:
            reason = str(exc)
        except (EOFError, OSError, paramiko.SSHException, ValueError, ProtocolError) as exc:
            reason = str(exc) or type(exc).__name__
        finally:
            self.closed.set()
            try:
                self.channel.close()
            except (OSError, EOFError, paramiko.SSHException):
                pass
            _close_transport(self.transport)
            self.events.session_closed(self, reason)

    def close(self) -> None:
        if self.closed.is_set():
            return
        try:
            self._send(make_bye(sender=self.my_fingerprint))
        except (SessionError, OSError, EOFError, paramiko.SSHException, ValueError):
            pass
        self.closed.set()
        try:
            self.channel.close()
        except (OSError, EOFError, paramiko.SSHException):
            pass
        _close_transport(self.transport)

    def wait(self, timeout: float | None = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout)


class _AuthHandler(paramiko.ServerInterface):
    """Per-connection server policy; accepts only pinned public keys."""

    def __init__(self, store: Store) -> None:
        self.store = store
        self.peer_key: paramiko.PKey | None = None
        self.subsystem: str | None = None
        self.subsystem_ready = threading.Event()

    def get_allowed_auths(self, username: str) -> str:
        return "publickey"

    def check_auth_none(self, username: str) -> int:
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username: str, password: str) -> int:
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        fingerprint = fingerprint_for_key(key)
        if self.store.find_by_fingerprint(fingerprint) is None:
            return paramiko.AUTH_FAILED
        self.peer_key = key
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_subsystem_request(self, channel: paramiko.Channel, name: str) -> bool:
        if name == SUBSYSTEM:
            self.subsystem = name
            self.subsystem_ready.set()
            return True
        return False

    def check_channel_shell_request(self, channel: paramiko.Channel) -> bool:
        return False

    def check_channel_exec_request(self, channel: paramiko.Channel, command: bytes) -> bool:
        return False

    def check_channel_pty_request(
        self,
        channel: paramiko.Channel,
        term: str,
        width: int,
        height: int,
        pixelwidth: int,
        pixelheight: int,
        in_foreground: bool,
    ) -> bool:
        return False

    def check_channel_x11_request(
        self,
        channel: paramiko.Channel,
        single_connection: bool,
        auth_protocol: str,
        auth_cookie: bytes,
        screen_number: int,
    ) -> bool:
        return False

    def check_channel_forward_agent_request(self, channel: paramiko.Channel) -> bool:
        return False

    def check_channel_direct_tcpip_request(
        self, chanid: int, origin: tuple[str, int], destination: tuple[str, int]
    ) -> int:
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_global_request(self, kind: str, msg: object) -> bool:
        return False


class Server:
    """Embedded SSH server that accepts pinned peers."""

    def __init__(
        self,
        identity: Identity,
        store: Store,
        events: SessionEvents,
        host: str = "127.0.0.1",
        port: int = 2222,
    ) -> None:
        self.identity = identity
        self.store = store
        self.events = events
        self.host = host
        self.port = port
        self.bound_port = port
        self._sock: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.sessions: set[PeerSession] = set()
        self._handshakes = threading.BoundedSemaphore(32)

    def start(self) -> None:
        family = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self.host, self.port))
            sock.listen(16)
            sock.settimeout(0.5)
        except OSError:
            sock.close()
            raise
        self._sock = sock
        self.bound_port = int(sock.getsockname()[1])
        self._thread = threading.Thread(target=self._accept_loop, name="kadak-server", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        for session in list(self.sessions):
            session.close()
        self.sessions.clear()

    def _accept_loop(self) -> None:
        while not self._stop.is_set() and self._sock is not None:
            try:
                client, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self._handshakes.acquire(blocking=False):
                client.close()
                continue
            threading.Thread(
                target=self._handle_connection, args=(client,), daemon=True
            ).start()

    def _handle_connection(self, client: socket.socket) -> None:
        transport = paramiko.Transport(client)
        transport.add_server_key(self.identity.key)
        handler = _AuthHandler(self.store)
        try:
            transport.start_server(server=handler)
            channel = transport.accept(timeout=10)
            if channel is None:
                return
            if not handler.subsystem_ready.wait(timeout=10) or handler.subsystem != SUBSYSTEM or handler.peer_key is None:
                channel.close()
                return
            fingerprint = fingerprint_for_key(handler.peer_key)
            peer = self.store.find_by_fingerprint(fingerprint)
            alias = peer.alias if peer else short_fingerprint(fingerprint)
            name = peer.alias if peer else "unknown peer"
            session = PeerSession(
                channel,
                transport,
                fingerprint,
                alias,
                name,
                self.events,
                outbound=False,
                my_fingerprint=self.identity.fingerprint,
            )
            self.sessions.add(session)
            self.events.session_opened(session)
            session.run()
        except (paramiko.SSHException, OSError, EOFError, ValueError) as exc:
            self.events.transport_error(None, str(exc) or type(exc).__name__)
        finally:
            if "session" in locals():
                self.sessions.discard(session)
            _close_transport(transport)
            self._handshakes.release()


def connect_peer(
    identity: Identity,
    peer: Peer,
    events: SessionEvents,
    timeout: float = 10.0,
) -> PeerSession:
    """Connect to a pinned peer, verifying its host key before any auth."""
    sock = socket.create_connection((peer.host, peer.port), timeout=timeout)
    transport = paramiko.Transport(sock)
    try:
        transport.start_client(timeout=timeout)
        remote_key = transport.get_remote_server_key()
        actual = fingerprint_for_key(remote_key)
        if actual != peer.fingerprint:
            raise SecurityError(
                f"host key mismatch for {peer.alias}: "
                f"expected {peer.fingerprint}, got {actual}"
            )
        transport.auth_publickey(USERNAME, identity.key)
        channel = transport.open_session(timeout=timeout)
        if not channel.invoke_subsystem(SUBSYSTEM):
            raise SecurityError("peer refused the kadak subsystem")
    except BaseException:
        _close_transport(transport)
        raise
    session = PeerSession(
        channel,
        transport,
        actual,
        peer.alias,
        peer.alias,
        events,
        outbound=True,
        my_fingerprint=identity.fingerprint,
    )
    events.session_opened(session)
    session.start()
    return session


def probe_peer(host: str, port: int, timeout: float = 5.0) -> tuple[str, str]:
    """Fetch a peer's public host key for explicit trust-on-first-use."""
    sock = socket.create_connection((host, port), timeout=timeout)
    transport = paramiko.Transport(sock)
    try:
        transport.start_client(timeout=timeout)
        key = transport.get_remote_server_key()
        return fingerprint_for_key(key), public_key_line(key)
    finally:
        _close_transport(transport)
