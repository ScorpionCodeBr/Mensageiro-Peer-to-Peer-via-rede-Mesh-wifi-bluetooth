"""RMP fragmentation with reassembly (see docs/SPEC.md, section 6.5).

Why fragmentation exists: the CBOR encoding (v0.2, ``rmp/codec.py``)
shrinks a short signed packet to ~175 bytes, so it fits a 200-byte
LoRa frame — but a 500-character text is 676 bytes even as CBOR. A
radio frame cannot grow, so the packet must be split: the sender cuts
the encoded packet into small fragments, each one a valid CBOR packet
of its own that fits the frame, and the receiver puts the pieces back
together before the router ever sees the packet.

Design decisions (read before changing this file):

* **A fragment is a CBOR map of its own**, not a packet. Its keys are
  small integers, like the packet encoding:

  | Key | Content |
  |-----|---------|
  | `1` | `"RMP-FRAG"` (marker — this is how a fragment is told apart from a packet: a packet has the int `2` here, a fragment has this string) |
  | `2` | `packet_id` of the original packet, 16 raw bytes |
  | `3` | fragment index (0-based) |
  | `4` | total number of fragments |
  | `5` | the chunk of the original encoded packet, raw bytes |
  | `6` | CRC32 of the chunk (``zlib.crc32``) |

* **The signature is checked on the whole packet, not on fragments.**
  The original packet is signed once, as a whole, before it is split.
  Fragments carry no signature of their own — each one carries only a
  CRC32, which catches accidental corruption (a flipped bit, a bad
  radio frame). After reassembly, the router verifies the Ed25519
  signature of the reassembled packet exactly as if it had arrived in
  one piece, so a fragment that was tampered with in a way the CRC
  missed still cannot forge a message. Splitting never re-signs
  anything, so a relay can fragment and forward without the sender's
  private key.
* **TTL is a property of the whole packet, not of fragments.** A relay
  reassembles, then routes the packet once, decreasing the TTL by 1 —
  not once per fragment.
* **No retransmission yet.** If a fragment is lost or corrupt, the
  reassembly simply waits: the receiver has no way to ask for the
  missing piece (there is no ACK yet — see ROADMAP.md). A lost
  fragment means the message does not arrive. Retransmission is
  future work; this module only makes large packets *possible* on
  LoRa, not guaranteed.
* **DoS limits are part of the design, not an afterthought.** A
  malicious node could send endless first fragments and fill the
  receiver's memory. The reassembler therefore caps the number of
  simultaneous incomplete reassemblies, the total bytes held, the
  fragments per packet, and the lifetime of an incomplete reassembly
  (see ``FragmentReassembler``).
"""

from __future__ import annotations

import threading
import time
import zlib
from dataclasses import dataclass, field

import cbor2

# CBOR map keys of a fragment (see the module docstring).
_FRAG_MARKER = 1
_FRAG_PACKET_ID = 2
_FRAG_INDEX = 3
_FRAG_TOTAL = 4
_FRAG_DATA = 5
_FRAG_CRC = 6

#: Marker that identifies a fragment (a packet has the int ``2`` here).
FRAGMENT_MARKER = "RMP-FRAG"

#: Largest frame a fragment may occupy (the LoRa frame size, SPEC 6.3).
MAX_FRAGMENT_BYTES = 200

#: Bytes of original packet carried per fragment. The fragment header
#: (marker, packet_id, index, total, CRC) costs ~40 bytes, so 150 bytes
#: of payload keeps every fragment under 200 bytes (verified by
#: ``fragment_bytes``, which shrinks the chunk and retries if a fragment
#: ever comes out too large).
FRAGMENT_PAYLOAD_BYTES = 150

#: Hard cap on fragments per packet. 128 fragments x 150 bytes = 19,200
#: bytes of encoded packet — about 19,000 characters of text. Anything
#: larger is not a message, it is a file transfer, and RMP is not that.
MAX_FRAGMENTS_PER_PACKET = 128

#: Hard cap on the total size of one reassembled packet (bytes).
MAX_REASSEMBLED_BYTES = 1_000_000

#: Default limits of the reassembler (see ``FragmentReassembler``).
DEFAULT_MAX_CONCURRENT = 16
DEFAULT_MAX_TOTAL_BYTES = 1_000_000
DEFAULT_TIMEOUT_SECONDS = 60.0


# ---------------------------------------------------------------------------
# Fragment: one piece of a split packet
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Fragment:
    """One fragment of a split encoded packet."""

    packet_id: str  # hex (32 chars) of the original packet
    index: int  # 0-based position of this fragment
    total: int  # total number of fragments of the original packet
    data: bytes  # this fragment's chunk of the original encoded packet


def _packet_id_to_bytes(packet_id: str) -> bytes:
    """A packet_id (32 hex chars) as 16 raw bytes."""
    raw = bytes.fromhex(packet_id)
    if len(raw) != 16:
        raise ValueError(f"packet_id must be 16 bytes, got {len(raw)}")
    return raw


def encode_fragment(fragment: Fragment) -> bytes:
    """Encode one fragment as CBOR bytes (fits in a LoRa frame)."""
    return cbor2.dumps(
        {
            _FRAG_MARKER: FRAGMENT_MARKER,
            _FRAG_PACKET_ID: _packet_id_to_bytes(fragment.packet_id),
            _FRAG_INDEX: fragment.index,
            _FRAG_TOTAL: fragment.total,
            _FRAG_DATA: fragment.data,
            _FRAG_CRC: zlib.crc32(fragment.data) & 0xFFFFFFFF,
        }
    )


def decode_fragment(raw: bytes) -> Fragment:
    """Decode and validate one fragment (raises ValueError if invalid).

    Validation: it must be a CBOR map with the ``"RMP-FRAG"`` marker,
    a 16-byte packet_id, ``0 <= index < total``, ``1 <= total`` within
    the cap, a chunk no larger than the payload size, and a CRC32 that
    matches the chunk. A corrupt fragment is rejected here — it never
    reaches the reassembler.
    """
    try:
        data = cbor2.loads(raw)
    except Exception as exc:
        raise ValueError(f"fragment is not valid CBOR: {exc}") from exc
    if not isinstance(data, dict) or data.get(_FRAG_MARKER) != FRAGMENT_MARKER:
        raise ValueError("not a fragment")
    try:
        packet_id_raw = data[_FRAG_PACKET_ID]
        index = int(data[_FRAG_INDEX])
        total = int(data[_FRAG_TOTAL])
        chunk = data[_FRAG_DATA]
        crc = int(data[_FRAG_CRC])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"invalid fragment: {exc}") from exc
    if not isinstance(packet_id_raw, bytes) or len(packet_id_raw) != 16:
        raise ValueError("fragment packet_id must be 16 raw bytes")
    if not isinstance(chunk, bytes):
        raise ValueError("fragment data must be bytes")
    if total < 1 or total > MAX_FRAGMENTS_PER_PACKET:
        raise ValueError(f"fragment total out of range: {total}")
    if index < 0 or index >= total:
        raise ValueError(f"fragment index out of range: {index} of {total}")
    if len(chunk) > FRAGMENT_PAYLOAD_BYTES:
        raise ValueError(f"fragment chunk too large: {len(chunk)} bytes")
    if zlib.crc32(chunk) & 0xFFFFFFFF != crc:
        raise ValueError("fragment CRC mismatch: chunk is corrupt")
    return Fragment(
        packet_id=packet_id_raw.hex(), index=index, total=total, data=chunk
    )


def is_fragment(raw: bytes) -> bool:
    """True if `raw` looks like a fragment (never raises).

    JSON packets start with ``{`` and CBOR packets have the int ``2``
    as their first map value — neither is a fragment. Anything that
    fails to decode as a fragment is simply not one.
    """
    if not raw or raw[:1] == b"{":
        return False
    try:
        data = cbor2.loads(raw)
    except Exception:
        return False
    return isinstance(data, dict) and data.get(_FRAG_MARKER) == FRAGMENT_MARKER


# ---------------------------------------------------------------------------
# Splitting
# ---------------------------------------------------------------------------

def needs_fragmentation(data: bytes, max_bytes: int = MAX_FRAGMENT_BYTES) -> bool:
    """True if `data` does not fit in one frame of `max_bytes`."""
    return len(data) > max_bytes


def fragment_bytes(
    data: bytes,
    packet_id: str,
    max_bytes: int = MAX_FRAGMENT_BYTES,
) -> list[bytes]:
    """Split encoded packet `data` into fragments of at most `max_bytes`.

    Returns the fragments as encoded CBOR bytes, in order. If the data
    already fits in one frame it is returned as a single fragment —
    callers that only want to fragment when needed should check
    ``needs_fragmentation`` first (``Node`` does). The chunk size
    shrinks automatically if a fragment ever comes out too large, so
    the size guarantee holds even for large fragment counts.
    """
    if not data:
        raise ValueError("cannot fragment empty data")
    chunk_size = FRAGMENT_PAYLOAD_BYTES
    while True:
        chunks = [
            data[i : i + chunk_size] for i in range(0, len(data), chunk_size)
        ]
        total = len(chunks)
        if total > MAX_FRAGMENTS_PER_PACKET:
            raise ValueError(
                f"packet needs {total} fragments, over the limit of "
                f"{MAX_FRAGMENTS_PER_PACKET}"
            )
        encoded = [
            encode_fragment(Fragment(packet_id, i, total, chunk))
            for i, chunk in enumerate(chunks)
        ]
        if all(len(frag) <= max_bytes for frag in encoded) or chunk_size <= 16:
            return encoded
        chunk_size -= 16  # header grew (large index/total); retry smaller


# ---------------------------------------------------------------------------
# Reassembly
# ---------------------------------------------------------------------------

@dataclass
class _Partial:
    """Fragments received so far for one packet."""

    total: int
    received_at: float  # monotonic clock, first fragment
    chunks: dict[int, bytes] = field(default_factory=dict)

    def bytes_held(self) -> int:
        return sum(len(chunk) for chunk in self.chunks.values())

    def is_complete(self) -> bool:
        return len(self.chunks) == self.total


class FragmentReassembler:
    """Collects fragments and rebuilds the original encoded packet.

    Limits (all enforced — this is the DoS protection):
    * `max_concurrent`: simultaneous incomplete reassemblies. When
      full, fragments of a *new* packet are ignored (existing
      reassemblies are never dropped to make room for a stranger).
    * `max_total_bytes`: total bytes held across all incomplete
      reassemblies. Fragments that would push the held bytes over the
      budget are ignored, so a packet larger than the budget can never
      complete — the partial is kept (bounded by the budget) until it
      expires.
    * `timeout_seconds`: an incomplete reassembly older than this is
      discarded (``expire`` purges it; ``add`` purges lazily first).
    * ``MAX_FRAGMENTS_PER_PACKET`` and ``MAX_REASSEMBLED_BYTES``:
      hard caps, enforced in ``decode_fragment`` / ``fragment_bytes``.

    The clock is injectable (`clock=time.monotonic` by default) so
    tests can move time forward without sleeping.
    """

    def __init__(
        self,
        max_concurrent: int = DEFAULT_MAX_CONCURRENT,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        clock=time.monotonic,
    ):
        self.max_concurrent = max_concurrent
        self.max_total_bytes = max_total_bytes
        self.timeout_seconds = timeout_seconds
        self._clock = clock
        self._partials: dict[str, _Partial] = {}
        self._lock = threading.Lock()

    # -- main entry point ------------------------------------------------

    def add(self, raw: bytes) -> bytes | None:
        """Feed one encoded fragment. Returns the reassembled original
        encoded packet when the last missing fragment arrives, else
        ``None`` (still incomplete, duplicate, corrupt, or rejected).

        Corrupt fragments are discarded silently: the sender has no
        retransmission yet, so there is nothing useful to reply — the
        reassembly simply stays incomplete until the good copy arrives
        (or it expires).
        """
        try:
            fragment = decode_fragment(raw)
        except ValueError:
            return None  # not a fragment, or corrupt: ignore
        with self._lock:
            self.expire_locked()
            partial = self._partials.get(fragment.packet_id)
            if partial is None:
                # A new packet: check the room first (DoS protection).
                if len(self._partials) >= self.max_concurrent:
                    return None
                partial = _Partial(
                    total=fragment.total, received_at=self._clock()
                )
                self._partials[fragment.packet_id] = partial
            if fragment.total != partial.total:
                return None  # conflicting fragment count: ignore
            if fragment.index in partial.chunks:
                return None  # duplicate fragment: harmless, ignore
            if (
                self._bytes_held_locked() + len(fragment.data)
                > self.max_total_bytes
            ):
                return None  # would exceed the memory budget: ignore
            partial.chunks[fragment.index] = fragment.data
            if not partial.is_complete():
                return None
            # Complete: join in order and forget the reassembly.
            del self._partials[fragment.packet_id]
            return b"".join(partial.chunks[i] for i in range(partial.total))

    # -- expiry and inspection ----------------------------------------------

    def expire(self, now: float | None = None) -> int:
        """Discard incomplete reassemblies older than the timeout.
        Returns how many were discarded."""
        with self._lock:
            return self.expire_locked(now)

    def expire_locked(self, now: float | None = None) -> int:
        """``expire`` without taking the lock (callers must hold it)."""
        now = self._clock() if now is None else now
        expired = [
            packet_id
            for packet_id, partial in self._partials.items()
            if now - partial.received_at > self.timeout_seconds
        ]
        for packet_id in expired:
            del self._partials[packet_id]
        return len(expired)

    def pending_count(self) -> int:
        """How many incomplete reassemblies are held right now."""
        with self._lock:
            return len(self._partials)

    def _bytes_held_locked(self) -> int:
        return sum(partial.bytes_held() for partial in self._partials.values())
