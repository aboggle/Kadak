from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest

from kadak.config import Peer, Store
from kadak.identity import Identity, fingerprint_for_key, public_key_line


@dataclass
class PeerSetup:
    name: str
    home: Path
    store: Store
    identity: Identity

    @property
    def peer_record(self) -> Peer:
        return Peer(
            alias=self.name,
            host="127.0.0.1",
            port=2222,
            public_key=self.identity.public_key(self.name),
            fingerprint=self.identity.fingerprint,
        )

    def pin(self, other: Peer, host: str, port: int) -> None:
        self.store.add_peer(
            Peer(
                alias=other.alias,
                host=host,
                port=port,
                public_key=other.public_key,
                fingerprint=other.fingerprint,
            )
        )


@pytest.fixture
def peers(tmp_path: Path) -> tuple[PeerSetup, PeerSetup]:
    setups = []
    for name in ("alice", "bob"):
        home = tmp_path / name
        store = Store(home)
        store.ensure()
        identity = Identity.generate(store.identity_path, "test-passphrase", name)
        setups.append(PeerSetup(name, home, store, identity))
    alice, bob = setups
    alice.pin(bob.peer_record, "127.0.0.1", 2222)
    bob.pin(alice.peer_record, "127.0.0.1", 2222)
    return alice, bob


def assert_identity_matches(identity: Identity) -> None:
    assert fingerprint_for_key(identity.key) == identity.fingerprint
    assert public_key_line(identity.key).startswith("ssh-ed25519 ")
