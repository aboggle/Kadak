from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from kadak.config import Peer
from kadak.identity import fingerprint_for_key
from kadak.transport import (
    PeerSession,
    SecurityError,
    Server,
    SessionEvents,
    connect_peer,
)

from tests.conftest import PeerSetup


class Collector(SessionEvents):
    def __init__(self) -> None:
        self.session: PeerSession | None = None
        self.opened = threading.Event()
        self.got_message = threading.Event()
        self.messages: list[str] = []
        self.closed = threading.Event()
        self.errors: list[str] = []
        self.lock = threading.Lock()

    def session_opened(self, session: PeerSession) -> None:
        self.session = session
        self.opened.set()

    def message_received(self, session: PeerSession, text: str) -> None:
        with self.lock:
            self.messages.append(text)
        self.got_message.set()

    def session_closed(self, session: PeerSession, reason: str) -> None:
        self.closed.set()

    def transport_error(self, session: PeerSession | None, reason: str) -> None:
        with self.lock:
            self.errors.append(reason)


def wait_for(event: threading.Event, timeout: float = 5.0) -> None:
    assert event.wait(timeout), "timed out waiting for transport event"


def start_bob(bob: PeerSetup, events: Collector) -> Server:
    server = Server(bob.identity, bob.store, events, "127.0.0.1", 0)
    server.start()
    return server


def alice_peer(alice: PeerSetup, port: int) -> Peer:
    return Peer(
        alias="bob",
        host="127.0.0.1",
        port=port,
        public_key=alice.store.load_peers()["bob"].public_key,
        fingerprint=alice.store.load_peers()["bob"].fingerprint,
    )


def test_bidirectional_messages(peers: tuple[PeerSetup, PeerSetup]) -> None:
    alice, bob = peers
    bob_events = Collector()
    alice_events = Collector()
    server = start_bob(bob, bob_events)
    try:
        session = connect_peer(alice.identity, alice_peer(alice, server.bound_port), alice_events)
        wait_for(bob_events.opened)
        session.send_text("hello bob")
        wait_for(bob_events.got_message)
        assert bob_events.messages == ["hello bob"]
        assert bob_events.session is not None
        bob_events.session.send_text("hi alice")
        wait_for(alice_events.got_message)
        assert alice_events.messages == ["hi alice"]
    finally:
        server.stop()


def test_host_key_mismatch_aborts_before_auth(peers: tuple[PeerSetup, PeerSetup]) -> None:
    alice, bob = peers
    bob_events = Collector()
    server = start_bob(bob, bob_events)
    try:
        bad = alice_peer(alice, server.bound_port)
        bad.fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        with pytest.raises(SecurityError):
            connect_peer(alice.identity, bad, Collector())
        time.sleep(0.2)
        assert not bob_events.opened.is_set()
    finally:
        server.stop()


def test_unpinned_client_is_rejected(peers: tuple[PeerSetup, PeerSetup]) -> None:
    alice, bob = peers
    bob.store.save_peers({})
    bob_events = Collector()
    server = start_bob(bob, bob_events)
    try:
        with pytest.raises(Exception):
            connect_peer(alice.identity, alice_peer(alice, server.bound_port), Collector(), timeout=5)
        time.sleep(0.2)
        assert not bob_events.opened.is_set()
    finally:
        server.stop()


def test_messages_are_never_written_to_disk(peers: tuple[PeerSetup, PeerSetup]) -> None:
    alice, bob = peers
    bob_events = Collector()
    server = start_bob(bob, bob_events)
    allowed = {"identity.key", "peers.json", "settings.json"}
    try:
        session = connect_peer(alice.identity, alice_peer(alice, server.bound_port), Collector())
        session.send_text("secret that must not be stored")
        wait_for(bob_events.got_message)
        for setup in peers:
            files = {p.name for p in setup.home.iterdir() if p.is_file()}
            assert files <= allowed
            for path in setup.home.iterdir():
                if path.is_file():
                    assert "secret that must not be stored" not in path.read_text(
                        encoding="utf-8", errors="ignore"
                    )
    finally:
        server.stop()


def test_fingerprint_stable_for_reloaded_key(peers: tuple[PeerSetup, PeerSetup]) -> None:
    alice, _ = peers
    reloaded = type(alice.identity).load(alice.store.identity_path, "test-passphrase")
    assert fingerprint_for_key(reloaded.key) == alice.identity.fingerprint


def test_home_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KADAK_HOME", str(tmp_path / "custom"))
    from kadak.config import default_home

    assert default_home() == tmp_path / "custom"
