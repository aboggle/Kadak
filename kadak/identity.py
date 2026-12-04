"""Ed25519 identity handling and key pinning helpers."""

from __future__ import annotations

import base64
import hashlib
import os
import stat
from pathlib import Path

import paramiko
from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_ssh_public_key,
)

from .config import ConfigError

KEY_TYPE = "ssh-ed25519"


class IdentityError(ConfigError):
    """Raised for invalid passphrases or unusable key material."""


def _public_blob(raw_public: bytes) -> bytes:
    msg = paramiko.Message()
    msg.add_string(KEY_TYPE.encode("ascii"))
    msg.add_string(raw_public)
    return msg.asbytes()


def fingerprint_for_key(key: paramiko.PKey) -> str:
    """Return the OpenSSH-style SHA256 fingerprint of a public key.

    Args:
        key: Public key to fingerprint.

    Returns:
        A ``SHA256:``-prefixed, base64-encoded digest without padding.
    """
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def short_fingerprint(fingerprint: str) -> str:
    """Return the first 12 base64 characters of a fingerprint.

    Args:
        fingerprint: Full ``SHA256:``-prefixed fingerprint.

    Returns:
        Short identifier suitable for display.

    Example:
        >>> short_fingerprint("SHA256:abcdefghijklmnopqrstuv")
        'abcdefghijkl'
    """
    return fingerprint.replace("SHA256:", "")[:12]


def color_for_fingerprint(fingerprint: str, palette: tuple[str, ...]) -> str:
    """Choose a stable palette color for a fingerprint.

    Args:
        fingerprint: Fingerprint used as the selection seed.
        palette: Non-empty tuple of color names or codes.

    Returns:
        The palette entry selected by the first byte of the digest.

    Raises:
        ZeroDivisionError: If ``palette`` is empty.
    """
    digest = hashlib.sha256(fingerprint.encode("utf-8")).digest()
    return palette[digest[0] % len(palette)]


def public_key_line(key: paramiko.PKey, comment: str = "") -> str:
    """Format a public key as an OpenSSH ``authorized_keys`` line.

    Args:
        key: Public key to serialize.
        comment: Optional trailing comment.

    Returns:
        A line of the form ``ssh-ed25519 <base64> [<comment>]``.
    """
    blob = key.get_base64()
    suffix = f" {comment}" if comment else ""
    return f"{KEY_TYPE} {blob}{suffix}"


def key_from_public_line(line: str) -> paramiko.Ed25519Key:
    """Parse an OpenSSH public-key line into a paramiko Ed25519 key.

    Args:
        line: Whitespace-separated ``ssh-ed25519 <base64> [comment]`` line.

    Returns:
        The decoded public key.

    Raises:
        IdentityError: If the line is not an Ed25519 key or cannot be decoded.
    """
    parts = line.strip().split()
    if len(parts) < 2 or parts[0] != KEY_TYPE:
        raise IdentityError("expected an ssh-ed25519 public key")
    try:
        loaded = load_ssh_public_key(f"{parts[0]} {parts[1]}".encode("ascii"))
    except (ValueError, InvalidKey, UnicodeError) as exc:
        raise IdentityError(f"invalid public key: {exc}") from exc
    if not hasattr(loaded, "public_bytes"):
        raise IdentityError("unsupported public key")
    try:
        raw = loaded.public_bytes(Encoding.Raw, PublicFormat.Raw)
    except (ValueError, TypeError) as exc:
        raise IdentityError("unsupported public key format") from exc
    return paramiko.Ed25519Key(data=_public_blob(raw))


def key_from_fingerprint_only(fingerprint: str) -> None:
    """Reject a fingerprint presented as a substitute for a public key.

    Args:
        fingerprint: Fingerprint the caller tried to pin on its own.

    Raises:
        IdentityError: Always; a full public key is required for pinning.
    """
    raise IdentityError(
        f"a full public key is required, not just {fingerprint}; "
        "share the output of `kadak id --key` out-of-band"
    )


class Identity:
    """Owns the local Ed25519 key pair used for both host and client auth.

    Attributes:
        key: Loaded paramiko Ed25519 private key.
        path: Location of the OpenSSH private key file.
        fingerprint: SHA256 fingerprint of the corresponding public key.
    """

    def __init__(self, key: paramiko.Ed25519Key, path: Path) -> None:
        """Initialize an identity from an already-loaded key.

        Args:
            key: Ed25519 private key.
            path: File the key was loaded from (or should be saved to).
        """
        self.key = key
        self.path = path
        self.fingerprint = fingerprint_for_key(key)

    @classmethod
    def generate(cls, path: Path, passphrase: str | None, comment: str = "") -> "Identity":
        """Generate a new Ed25519 identity and write it to ``path``.

        The private key file is created with owner-only permissions. A failed
        write is cleaned up before the exception propagates.

        Args:
            path: Destination for the OpenSSH PEM private key.
            passphrase: Passphrase to encrypt the key, or None for no encryption.
            comment: Comment stored with the key when it is reloaded.

        Returns:
            The freshly generated and loaded ``Identity``.

        Raises:
            OSError: If the key file cannot be created.
            IdentityError: If the written key cannot be loaded.
        """
        path.parent.mkdir(parents=True, exist_ok=True)
        private = Ed25519PrivateKey.generate()
        protection: NoEncryption | BestAvailableEncryption
        if passphrase:
            protection = BestAvailableEncryption(passphrase.encode("utf-8"))
        else:
            protection = NoEncryption()
        pem = private.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, protection)
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(pem)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        try:
            path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        return cls.load(path, passphrase)

    @classmethod
    def load(cls, path: Path, passphrase: str | None = None) -> "Identity":
        """Load an Ed25519 identity from an OpenSSH private key file.

        Args:
            path: Private key file to read.
            passphrase: Passphrase for an encrypted key, or None.

        Returns:
            The loaded ``Identity``.

        Raises:
            IdentityError: If the file is missing, encrypted, unreadable, or
                not an Ed25519 key.
        """
        password = passphrase.encode("utf-8") if passphrase else None
        try:
            key = paramiko.Ed25519Key.from_private_key_file(str(path), password=password)
        except paramiko.ssh_exception.PasswordRequiredException as exc:
            raise IdentityError("identity key is passphrase-protected") from exc
        except paramiko.ssh_exception.SSHException as exc:
            raise IdentityError(f"cannot load identity key: {exc}") from exc
        if not isinstance(key, paramiko.Ed25519Key):
            raise IdentityError("identity key must be Ed25519")
        return cls(key, path)

    def public_key(self, comment: str = "") -> str:
        """Return this identity's public key as an OpenSSH line.

        Args:
            comment: Optional trailing comment.

        Returns:
            ``ssh-ed25519 <base64> [<comment>]`` string for sharing.
        """
        return public_key_line(self.key, comment)
