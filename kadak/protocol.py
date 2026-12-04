"""Minimal, strictly validated wire protocol carried inside an SSH subsystem.

Every frame is: 4-byte magic + 4-byte big-endian payload length + UTF-8 JSON.
Messages exist only in transit; nothing here is written to disk.
"""

from __future__ import annotations

import json
import struct
from dataclasses import dataclass
from typing import Any

import paramiko

MAGIC = b"KDK1"
HEADER = struct.Struct(">4sI")
MAX_FRAME = 256 * 1024
MAX_TEXT = 8192
VERSION = 1

HELLO = "hello"
TEXT = "text"
BYE = "bye"


class ProtocolError(Exception):
    """Raised for malformed or oversized frames."""


@dataclass(frozen=True)
class Message:
    type: str
    text: str = ""
    sender: str = ""
    version: int = VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "t": self.type,
            "v": self.version,
            "text": self.text,
            "from": self.sender,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "Message":
        if not isinstance(raw, dict):
            raise ProtocolError("frame is not an object")
        kind = raw.get("t")
        if kind not in (HELLO, TEXT, BYE):
            raise ProtocolError("unknown message type")
        version = raw.get("v")
        if not isinstance(version, int) or version != VERSION:
            raise ProtocolError("incompatible protocol version")
        text = raw.get("text", "")
        sender = raw.get("from", "")
        if not isinstance(text, str) or len(text) > MAX_TEXT:
            raise ProtocolError("invalid text payload")
        if not isinstance(sender, str) or len(sender) > 200:
            raise ProtocolError("invalid sender")
        return cls(type=kind, text=text, sender=sender, version=version)


def make_text(text: str, sender: str = "") -> Message:
    if not isinstance(text, str) or not text:
        raise ProtocolError("empty message")
    if len(text) > MAX_TEXT:
        raise ProtocolError(f"message exceeds {MAX_TEXT} characters")
    return Message(type=TEXT, text=text, sender=sender)


def make_hello(sender: str = "") -> Message:
    return Message(type=HELLO, sender=sender)


def make_bye(sender: str = "") -> Message:
    return Message(type=BYE, sender=sender)


def encode(message: Message) -> bytes:
    payload = json.dumps(
        message.to_dict(), ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    if len(payload) > MAX_FRAME:
        raise ProtocolError("frame too large")
    return HEADER.pack(MAGIC, len(payload)) + payload


def _recv_exact(channel: paramiko.Channel, length: int) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining:
        chunk = channel.recv(remaining)
        if not chunk:
            raise EOFError("connection closed")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def receive(channel: paramiko.Channel) -> Message | None:
    """Read one frame. Returns None on a clean EOF before a new frame."""
    header = b""
    while len(header) < HEADER.size:
        chunk = channel.recv(HEADER.size - len(header))
        if not chunk:
            if not header:
                return None
            raise ProtocolError("truncated frame header")
        header += chunk
    magic, length = HEADER.unpack(header)
    if magic != MAGIC:
        raise ProtocolError("bad frame magic")
    if length == 0 or length > MAX_FRAME:
        raise ProtocolError("invalid frame length")
    payload = _recv_exact(channel, length)
    try:
        raw = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ProtocolError("invalid frame encoding") from exc
    return Message.from_dict(raw)
