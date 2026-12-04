"""On-disk state for Kadak.

Only identity keys, settings and *pinned peer keys* live on disk.  Chat
messages are deliberately never written to any file.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

APP_NAME = "kadak"
SUBSYSTEM = "kadak"

ALIAS_RE = re.compile(r"[A-Za-z0-9_.-]{1,32}")


class ConfigError(Exception):
    """Raised when configuration is missing, corrupt or unsafe."""


def default_home() -> Path:
    """Return the config directory.

    ``KADAK_HOME`` overrides the default ``~/.kadak`` location.

    Returns:
        Path to the config directory; it is not created here.
    """
    override = os.environ.get("KADAK_HOME")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".kadak"


def _restrict(path: Path) -> None:
    """Best-effort owner-only permissions (a no-op on filesystems without POSIX modes)."""
    try:
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def _atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        _restrict(tmp)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def validate_alias(alias: str) -> str:
    """Validate a peer alias.

    Args:
        alias: Candidate alias of 1-32 letters, digits, ``.``, ``_`` or ``-``.

    Returns:
        The alias unchanged when valid.

    Raises:
        ConfigError: If the alias is empty, too long, or has other characters.

    Example:
        >>> validate_alias("alice.home")
        'alice.home'
    """
    if not ALIAS_RE.fullmatch(alias):
        raise ConfigError("alias must be 1-32 chars: letters, digits, '.', '_' or '-'")
    return alias


def validate_endpoint(host: str, port: int) -> tuple[str, int]:
    """Validate a host and port pair.

    Args:
        host: Hostname or IP address; must be non-empty, free of whitespace
            and at most 253 characters.
        port: TCP port number.

    Returns:
        A validated ``(host, port)`` tuple with a stripped host and int port.

    Raises:
        ConfigError: If the host or port is invalid.
    """
    host = host.strip()
    if not host or any(ch.isspace() for ch in host) or len(host) > 253:
        raise ConfigError("invalid host")
    if not 1 <= int(port) <= 65535:
        raise ConfigError("port must be between 1 and 65535")
    return host, int(port)


def parse_endpoint(value: str, default_port: int = 2222) -> tuple[str, int]:
    """Parse a ``host:port`` or bare ``host`` endpoint string.

    Bracketed IPv6 literals such as ``[::1]:2222`` are supported; a bare
    host uses ``default_port``.

    Args:
        value: Endpoint string to parse.
        default_port: Port used when ``value`` has no explicit port.

    Returns:
        A validated ``(host, port)`` tuple.

    Raises:
        ConfigError: If the string is malformed or the endpoint is invalid.

    Example:
        >>> parse_endpoint("127.0.0.1:2223")
        ('127.0.0.1', 2223)
    """
    value = value.strip()
    if ":" in value and not value.startswith("["):
        host, _, port = value.rpartition(":")
        if not port.isdigit():
            raise ConfigError(f"invalid endpoint: {value}")
        return validate_endpoint(host, int(port))
    if value.startswith("[") and "]:" in value:
        host, _, port = value[1:].partition("]:")
        if not port.isdigit():
            raise ConfigError(f"invalid endpoint: {value}")
        return validate_endpoint(host, int(port))
    return validate_endpoint(value, default_port)


@dataclass
class Settings:
    """Local display and listen settings persisted in ``settings.json``.

    Attributes:
        display_name: Name shown to peers for this identity.
        listen_host: Address the embedded SSH server binds to.
        listen_port: TCP port the embedded SSH server listens on.
    """

    display_name: str = ""
    listen_host: str = "127.0.0.1"
    listen_port: int = 2222

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the settings."""
        return {
            "display_name": self.display_name,
            "listen_host": self.listen_host,
            "listen_port": self.listen_port,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Settings":
        """Build settings from a decoded JSON object.

        Args:
            raw: Decoded ``settings.json`` payload; missing keys use defaults.

        Returns:
            Validated ``Settings`` instance.

        Raises:
            ConfigError: If the payload is corrupt or has invalid values.
        """
        if not isinstance(raw, dict):
            raise ConfigError("settings.json is corrupt")
        try:
            display_name = raw.get("display_name", "")
            listen_host = raw.get("listen_host", "127.0.0.1")
            if not isinstance(display_name, str) or not isinstance(listen_host, str):
                raise ValueError("display_name and listen_host must be strings")
            host, port = validate_endpoint(listen_host, int(raw.get("listen_port", 2222)))
            return cls(display_name=display_name, listen_host=host, listen_port=port)
        except (TypeError, ValueError, ConfigError) as exc:
            raise ConfigError(f"invalid settings: {exc}") from exc


@dataclass
class Peer:
    """A peer whose public key has been explicitly pinned.

    Attributes:
        alias: Short local name used to address the peer.
        host: Hostname or IP address of the peer.
        port: TCP port of the peer's embedded SSH server.
        public_key: OpenSSH public key line as pinned by the user.
        fingerprint: SHA256 fingerprint of the pinned public key.
        added_at: Unix timestamp (seconds) when the peer was pinned.
    """

    alias: str
    host: str
    port: int
    public_key: str
    fingerprint: str
    added_at: int = field(default_factory=lambda: int(time.time()))

    def endpoint(self) -> str:
        """Return a display-friendly ``host:port`` string.

        Returns:
            Endpoint with IPv6 hosts wrapped in brackets.
        """
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the peer."""
        return {
            "alias": self.alias,
            "host": self.host,
            "port": self.port,
            "public_key": self.public_key,
            "fingerprint": self.fingerprint,
            "added_at": self.added_at,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Peer":
        """Build a peer from one decoded ``peers.json`` entry.

        Args:
            raw: Decoded peer entry.

        Returns:
            Validated ``Peer`` instance.

        Raises:
            ConfigError: If required fields are missing or invalid.
        """
        try:
            if not isinstance(raw, dict):
                raise TypeError("peer entry must be an object")
            alias = validate_alias(str(raw["alias"]))
            host, port = validate_endpoint(str(raw["host"]), int(raw["port"]))
            public_key, fingerprint = raw["public_key"], raw["fingerprint"]
            if not isinstance(public_key, str) or not isinstance(fingerprint, str):
                raise TypeError("public_key and fingerprint must be strings")
            return cls(alias, host, port, public_key, fingerprint, int(raw.get("added_at", 0)))
        except (KeyError, TypeError, ValueError, ConfigError) as exc:
            raise ConfigError(f"invalid peer entry: {exc}") from exc


class Store:
    """Manages ~/.kadak with owner-only permissions and atomic writes."""

    def __init__(self, home: Path | None = None) -> None:
        """Initialize a store rooted at ``home``.

        Args:
            home: Explicit config directory; defaults to :func:`default_home`.
        """
        self.home = (home or default_home()).expanduser().resolve()

    @property
    def identity_path(self) -> Path:
        """Path to the private Ed25519 identity key."""
        return self.home / "identity.key"

    @property
    def settings_path(self) -> Path:
        """Path to ``settings.json``."""
        return self.home / "settings.json"

    @property
    def peers_path(self) -> Path:
        """Path to ``peers.json``."""
        return self.home / "peers.json"

    def ensure(self) -> None:
        """Create the config directory with owner-only access if needed.

        Raises:
            ConfigError: If the directory cannot be created.
        """
        try:
            self.home.mkdir(parents=True, exist_ok=True)
            try:
                self.home.chmod(stat.S_IRWXU)
            except OSError:
                pass
        except OSError as exc:
            raise ConfigError(f"cannot create config directory {self.home}: {exc}") from exc

    def is_initialized(self) -> bool:
        """Return True when an identity key file exists."""
        return self.identity_path.is_file()

    def load_settings(self) -> Settings:
        """Load settings, using defaults when no file exists.

        Returns:
            Persisted or default ``Settings``.

        Raises:
            ConfigError: If the file is unreadable or corrupt.
        """
        try:
            raw = json.loads(self.settings_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return Settings()
        except (OSError, ValueError) as exc:
            raise ConfigError(f"cannot read settings: {exc}") from exc
        return Settings.from_dict(raw)

    def save_settings(self, settings: Settings) -> None:
        """Atomically write settings to ``settings.json``.

        Args:
            settings: Settings to persist.
        """
        self.ensure()
        _atomic_write_json(self.settings_path, settings.to_dict())

    def load_peers(self) -> dict[str, Peer]:
        """Load all pinned peers keyed by alias.

        Returns:
            Mapping of alias to ``Peer``; empty when no file exists.

        Raises:
            ConfigError: If the file is unreadable, corrupt or has bad entries.
        """
        try:
            raw = json.loads(self.peers_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            raise ConfigError(f"cannot read peers: {exc}") from exc
        if not isinstance(raw, list):
            raise ConfigError("peers.json is corrupt")
        peers: dict[str, Peer] = {}
        for entry in raw:
            peer = Peer.from_dict(entry)
            peers[peer.alias] = peer
        return peers

    def save_peers(self, peers: dict[str, Peer]) -> None:
        """Atomically write the peer table to ``peers.json``.

        Args:
            peers: Mapping of alias to ``Peer`` to persist.
        """
        self.ensure()
        _atomic_write_json(self.peers_path, [p.to_dict() for p in peers.values()])

    def add_peer(self, peer: Peer) -> None:
        """Pin a peer, replacing any entry with the same alias.

        Args:
            peer: Peer to add.
        """
        peers = self.load_peers()
        peers[peer.alias] = peer
        self.save_peers(peers)

    def remove_peer(self, alias: str) -> bool:
        """Remove a pinned peer.

        Args:
            alias: Alias of the peer to forget.

        Returns:
            True if a peer was removed, False if the alias was unknown.
        """
        peers = self.load_peers()
        if alias not in peers:
            return False
        del peers[alias]
        self.save_peers(peers)
        return True

    def find_by_fingerprint(self, fingerprint: str) -> Peer | None:
        """Find the peer pinned with a given key fingerprint.

        Args:
            fingerprint: Fingerprint to look up.

        Returns:
            Matching ``Peer``, or None when no peer is pinned with that key.
        """
        for peer in self.load_peers().values():
            if peer.fingerprint == fingerprint:
                return peer
        return None
