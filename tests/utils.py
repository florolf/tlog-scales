from tlog_scales.signing import NoteSignature, Vkey
from tlog_scales.tlog import TreeHead
from tlog_scales.utils import sha256


class DummySigner:
    def __init__(self, name: str = 'dummy', key_id: int | None = None):
        self.vkey = Vkey(name, key_id, 0, b'')

    def sign(self, th: TreeHead) -> NoteSignature:
        return NoteSignature.from_vkey_signature(self.vkey, sha256(th.serialize().encode()))
