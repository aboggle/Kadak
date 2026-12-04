from __future__ import annotations

import os

import pytest

from kadak.identity import fingerprint_for_key, key_from_public_line
from kadak.protocol import (
    MAX_FRAME,
    MAX_TEXT,
    ProtocolError,
    encode,
    make_bye,
    make_hello,
    make_text,
    receive,
)

from tests.conftest import assert_identity_matches


def test_identity_generation_fingerprint_and_public_key(peers):
    for setup in peers:
        assert_identity_matches(setup.identity)
        if os.name != "nt":
            assert setup.identity.path.stat().st_mode & 0o077 == 0
        parsed = key_from_public_line(setup.identity.public_key(setup.name))
        assert fingerprint_for_key(parsed) == setup.identity.fingerprint


def test_identity_can_be_reloaded(peers):
    alice, _ = peers
    reloaded = type(alice.identity).load(alice.store.identity_path, "test-passphrase")
    assert reloaded.fingerprint == alice.identity.fingerprint


def test_wrong_passphrase_rejected(peers):
    alice, _ = peers
    with pytest.raises(Exception):
        type(alice.identity).load(alice.store.identity_path, "not-the-passphrase")


def test_text_frame_roundtrip():
    frame = encode(make_text("hello 🌍", sender="SHA256:abc"))
    assert len(frame) < MAX_FRAME
    channel = _FakeChannel(frame)
    message = receive(channel)
    assert message is not None
    assert message.type == "text"
    assert message.text == "hello 🌍"
    assert message.sender == "SHA256:abc"


def test_control_frames_roundtrip():
    for message in (make_hello("a"), make_bye("b")):
        received = receive(_FakeChannel(encode(message)))
        assert received is not None
        assert received.type == message.type


def test_bad_magic_rejected():
    frame = bytearray(encode(make_text("hi")))
    frame[0] = 0
    with pytest.raises(ProtocolError):
        receive(_FakeChannel(bytes(frame)))


def test_oversized_text_rejected():
    with pytest.raises(ProtocolError):
        make_text("x" * (MAX_TEXT + 1))


class _FakeChannel:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def recv(self, size: int) -> bytes:
        chunk = self.data[:size]
        self.data = self.data[len(chunk) :]
        return chunk
