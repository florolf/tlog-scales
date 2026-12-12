import hashlib

from tlog_scales.signing import NoteSignature, Vkey
from tlog_scales.tlog import TreeHead


class DummySigner:
    def __init__(self, name: str = 'dummy', key_id: int | None = None, size: int = 32):
        self.vkey = Vkey(name, key_id, 0, b'')
        self.size = size

    def sign(self, th: TreeHead) -> NoteSignature:
        payload = hashlib.shake_256(th.serialize().encode()).digest(self.size)
        return NoteSignature.from_vkey_signature(self.vkey, payload)
