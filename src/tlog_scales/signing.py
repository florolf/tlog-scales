from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol, Self

import cryptography.exceptions
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey,
    MLDSA44PublicKey,
)

from .tlog import TreeHead
from .utils import b64dec, b64enc, sha256

logger = logging.getLogger(__name__)


class SignatureInvalid(Exception):
    pass


@dataclass(frozen=True)
class NoteSignature:
    name: str
    key_id: int
    payload: bytes

    def __str__(self) -> str:
        return f"NoteSignature(name={self.name}, key_id={self.key_id:08x}, payload={self.payload.hex()})"

    def serialize(self) -> str:
        return f'\u2014 {self.name} {b64enc(self.key_id.to_bytes(4) + self.payload)}'

    @classmethod
    def from_line(cls, line: str) -> Self:
        if line[0] != '\u2014':
            raise ValueError('em-dash missing')

        _, name, blob = line.split()
        payload = b64dec(blob)
        key_id = int.from_bytes(payload[:4])

        return cls(name, key_id, payload[4:])

    @classmethod
    def from_vkey_signature(cls, vkey: Vkey, signature: bytes) -> Self:
        return cls(vkey.name, vkey.key_id, signature)


@dataclass(frozen=True)
class VerifiedSignature:
    vkey: Vkey
    raw: NoteSignature


@dataclass(frozen=True)
class PlainSignature(VerifiedSignature):
    pass


@dataclass(frozen=True)
class Cosignature(VerifiedSignature):
    timestamp: int


def _mldsa44_signature_payload(signer: str, timestamp: int, th: TreeHead) -> bytes:
    data = bytearray()

    def append_u8_vector(payload: bytes) -> None:
        nonlocal data
        data += len(payload).to_bytes(1)
        data += payload

    data += b'subtree/v1\n\0'
    append_u8_vector(signer.encode())
    data += timestamp.to_bytes(8)
    append_u8_vector(th.origin.encode())
    data += (0).to_bytes(8) # start must be 0 for checkpoints
    data += th.size.to_bytes(8)
    data += th.root_hash

    return bytes(data)


class CheckpointSigner(Protocol):
    vkey: Vkey

    def sign(self, th: TreeHead) -> NoteSignature:
        ...


class DummySigner:
    def __init__(self, name: str = 'dummy', key_id: int | None = None):
        self.vkey = Vkey(name, key_id, 0, b'')

    def sign(self, th: TreeHead) -> NoteSignature:
        return NoteSignature.from_vkey_signature(self.vkey, sha256(th.serialize().encode()))


class FixedPayloadSigner:
    def __init__(self, vkey: Vkey, payload: bytes):
        self.vkey = vkey
        self.payload = payload

    def sign(self, th: TreeHead) -> NoteSignature:
        return NoteSignature.from_vkey_signature(self.vkey, self.payload)


class PlainEd25519Signer:
    def __init__(self, name: str, key: Ed25519PrivateKey | bytes):
        if isinstance(key, bytes):
            self.key = Ed25519PrivateKey.from_private_bytes(key)
        else:
            self.key = key

        self.vkey = Vkey(name, None, 1, self.key.public_key().public_bytes_raw())

    def sign(self, th: TreeHead) -> NoteSignature:
        sig = self.key.sign(th.serialize().encode())
        return NoteSignature.from_vkey_signature(self.vkey, sig)


class Ed25519CosignatureSigner:
    def __init__(self, name: str, key: Ed25519PrivateKey | bytes):
        if isinstance(key, bytes):
            self.key = Ed25519PrivateKey.from_private_bytes(key)
        else:
            self.key = key

        self.vkey = Vkey(name, None, 4, self.key.public_key().public_bytes_raw())

    def sign(self, th: TreeHead) -> NoteSignature:
        now = int(time.time())
        sig_payload = f"cosignature/v1\ntime {now}\n{th.serialize()}".encode()
        data = now.to_bytes(8) + self.key.sign(sig_payload)
        return NoteSignature.from_vkey_signature(self.vkey, data)


class MLDSA44CosignatureSigner:
    def __init__(self, name: str, key: MLDSA44PrivateKey | bytes):
        if isinstance(key, bytes):
            self.key = MLDSA44PrivateKey.from_seed_bytes(key)
        else:
            self.key = key

        self.vkey = Vkey(name, None, 6, self.key.public_key().public_bytes_raw())

    def sign(self, th: TreeHead) -> NoteSignature:
        now = int(time.time())
        sig_payload = _mldsa44_signature_payload(self.vkey.name, now, th)
        data = now.to_bytes(8) + self.key.sign(sig_payload)
        return NoteSignature.from_vkey_signature(self.vkey, data)


class VkeyVerifier(ABC):
    vkey: Vkey

    def __init__(self, vkey: Vkey):
        self.vkey = vkey

    @abstractmethod
    def _verify(self, note: NoteSignature, th: TreeHead) -> VerifiedSignature:
        raise NotImplementedError

    def verify(self, note: NoteSignature, th: TreeHead) -> VerifiedSignature:
        if not self.vkey.match(note):
            raise SignatureInvalid(f"verifier {self} doesn't match note signature {note}")

        return self._verify(note, th)


class PlainEd25519Verifier(VkeyVerifier):
    def __init__(self, vkey: Vkey):
        assert vkey.sig_type == 1

        super().__init__(vkey)
        self.key = Ed25519PublicKey.from_public_bytes(vkey.pubkey)

    def __str__(self) -> str:
        return f'PlainEd25519Verifier({self.vkey})'

    def _verify(self, note: NoteSignature, th: TreeHead) -> PlainSignature:
        data = th.serialize().encode()
        try:
            self.key.verify(note.payload, data)
        except cryptography.exceptions.InvalidSignature as e:
            raise SignatureInvalid from e

        return PlainSignature(self.vkey, note)


class Ed25519CosignatureVerifier(VkeyVerifier):
    def __init__(self, vkey: Vkey):
        assert vkey.sig_type == 4

        super().__init__(vkey)
        self.key = Ed25519PublicKey.from_public_bytes(vkey.pubkey)

    def __str__(self) -> str:
        return f'Ed25519CosignatureVerifier({self.vkey})'

    def _verify(self, note: NoteSignature, th: TreeHead) -> Cosignature:
        timestamp = int.from_bytes(note.payload[0:8])
        message = f'cosignature/v1\ntime {timestamp}\n'.encode()
        message += th.serialize().encode()

        try:
            self.key.verify(note.payload[8:], message)
        except cryptography.exceptions.InvalidSignature as e:
            raise SignatureInvalid from e

        return Cosignature(self.vkey, note, timestamp)


class MLDSA44CosignatureVerifier(VkeyVerifier):
    def __init__(self, vkey: Vkey):
        assert vkey.sig_type == 6

        super().__init__(vkey)
        self.cosigner_name  = vkey.name
        self.key = MLDSA44PublicKey.from_public_bytes(vkey.pubkey)

    def __str__(self) -> str:
        return f'MLDSA44CosignatureVerifier({self.vkey})'

    def _verify(self, note: NoteSignature, th: TreeHead) -> Cosignature:
        timestamp = int.from_bytes(note.payload[0:8])
        data = _mldsa44_signature_payload(self.cosigner_name, timestamp, th)

        try:
            self.key.verify(note.payload[8:], data)
        except cryptography.exceptions.InvalidSignature as e:
            raise SignatureInvalid from e

        return Cosignature(self.vkey, note, timestamp)


CosignatureVerifier = Ed25519CosignatureVerifier | MLDSA44CosignatureVerifier


class Vkey:
    def __init__(self, name: str, key_id: int | None, sig_type: int, pubkey: bytes):
        self.name = name

        if key_id is None:
            h = sha256(name.encode() + b'\x0a' + sig_type.to_bytes() + pubkey)
            key_id = int.from_bytes(h[:4])
        elif not (0 <= key_id <= 0xffffffff):
            raise ValueError(f'key_id {key_id:x} out of range')

        self.key_id = key_id

        self.sig_type = sig_type
        self.pubkey = pubkey

        self._verifier = None

    def __str__(self) -> str:
        return f'Vkey(name={self.name}, key_id={self.key_id:08x}, sig_type={self.sig_type}, pubkey={self.pubkey.hex()})'

    def identity(self) -> tuple[str, int]:
        return (self.name, self.key_id)

    def key_params(self) -> tuple[int, bytes]:
        return (self.sig_type, self.pubkey)

    def equivalent(self, other: Vkey) -> bool:
        return self.key_params() == other.key_params()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Vkey):
            return False

        return self.identity() == other.identity() and self.equivalent(other)

    def __hash__(self) -> int:
        return hash((self.identity(), self.key_params()))

    def serialize(self):
        return f'{self.name}+{self.key_id:08x}+{b64enc(self.sig_type.to_bytes() + self.pubkey)}'

    @classmethod
    def from_string(cls, vkey: str) -> Self:
        name, key_id_str, b64 = vkey.split('+', maxsplit=2)

        key_id = int.from_bytes(bytes.fromhex(key_id_str))
        payload = b64dec(b64)

        return cls(name, key_id, payload[0], payload[1:])

    def match(self, signature: NoteSignature) -> bool:
        return self.key_id == signature.key_id and self.name == signature.name

    def verify(self, note: NoteSignature, th: TreeHead) -> VerifiedSignature:
        return self.get_verifier().verify(note, th)

    def get_verifier(self) -> VkeyVerifier:
        if self._verifier is not None:
            return self._verifier

        match self.sig_type:
            case 1:
                verifier = PlainEd25519Verifier(self)
            case 4:
                verifier = Ed25519CosignatureVerifier(self)
            case 6:
                verifier = MLDSA44CosignatureVerifier(self)
            case _:
                raise NotImplementedError(f'unsupported signature type {self.sig_type} for verification')

        self._verifier = verifier
        return verifier


class VkeySet:
    def __init__(self, *args: Vkey):
        self.keys: dict[tuple[str, int], Vkey] = {}

        for arg in args:
            self.add(arg)

    def add(self, vkey: Vkey) -> None:
        self.keys[(vkey.name, vkey.key_id)] = vkey

    def get(self, sig: NoteSignature) -> Vkey | None:
        return self.keys.get((sig.name, sig.key_id))

    def verify(self, sigs: Iterable[NoteSignature], th: TreeHead) -> set[tuple[Vkey, VerifiedSignature]]:
        valid = set()

        for sig in sigs:
            vkey = self.get(sig)
            if vkey is None:
                continue

            verifier = vkey.get_verifier()
            try:
                verified = verifier.verify(sig, th)
                valid.add((vkey, verified))
            except Exception as e:
                logger.warning(f'verifying {sig} on {th} and vkey {vkey} failed', exc_info=e)

        return valid
