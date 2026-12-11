"""Independent Codex-assisted validation of embit PR 196, head 29bd97f.

Run with PYTHONPATH=src python review_seek196.py, or the pinned MicroPython
1.11 unix binary with the repository helper's module shims. Synthetic
transactions exercise parsing/serialization; no signature validity is claimed.
"""
from io import BytesIO
from embit.psbt import PSBT, PSBTError
from embit.psbtview import PSBTView, GlobalTransactionView
from embit.transaction import Transaction, TransactionInput, TransactionOutput
from embit.script import Script


class SeekOnly:
    def __init__(self, data):
        self.inner = BytesIO(data)

    def read(self, size=-1):
        return self.inner.read(size)

    def readinto(self, buf):
        return self.inner.readinto(buf)

    def seek(self, offset, whence=0):
        return self.inner.seek(offset, whence)


tx = Transaction(
    version=2,
    vin=[TransactionInput(bytes([n]) * 32, n, sequence=n + 7) for n in (1, 2)],
    vout=[TransactionOutput(n * 1000, Script(b"\x51" * n)) for n in (1, 2, 3)],
    locktime=12345,
)
prefixes = (b"", b"x", b"p" * 17, b"p" * 257)
psbt_cases = 0
bounded_cases = 0
for prefix in prefixes:
    for version in (None, 2):
        raw = PSBT(tx, version=version).serialize()
        for explicit in (False, True):
            stream = SeekOnly(prefix + raw)
            # view() reads from the current cursor even with an explicit offset.
            stream.seek(len(prefix))
            view = PSBTView.view(stream, offset=len(prefix)) if explicit else PSBTView.view(stream)
            assert view.num_inputs == 2 and view.num_outputs == 3
            assert view.locktime == tx.locktime
            for i in range(2):
                assert view.vin(i).serialize() == tx.vin[i].serialize()
            for i in range(3):
                assert view.vout(i).serialize() == tx.vout[i].serialize()
            # External cursor changes must not change subsequent writes.
            for position in (0, len(prefix + raw)):
                stream.seek(position)
                out = BytesIO()
                view.write_to(out)
                assert out.getvalue() == raw
            psbt_cases += 1
    raw_tx = tx.serialize()
    for delta in (-1, 0, 1):
        length = len(raw_tx) + delta
        stream = SeekOnly(prefix + raw_tx + b"sentinel")
        view = GlobalTransactionView(stream, len(prefix), length)
        if delta:
            try:
                view.locktime
            except PSBTError:
                pass
            else:
                raise AssertionError("accepted wrong transaction value length")
            assert stream.seek(0, 1) <= len(prefix) + length
        else:
            assert view.version == tx.version
            assert view.num_vin == 2 and view.num_vout == 3
            assert view.locktime == tx.locktime
            assert [x.serialize() for x in view.iter_vin()] == [x.serialize() for x in tx.vin]
            assert [x.serialize() for x in view.iter_vout()] == [x.serialize() for x in tx.vout]
        bounded_cases += 1
print("seek-only PSBT offset cases:", psbt_cases)
print("bounded transaction length cases:", bounded_cases)
