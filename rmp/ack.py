"""RMP fragment ACK and retransmission (see docs/SPEC.md, section 6.6).

Why this module exists: fragmentation (v0.3, ``rmp/fragment.py``) made
long messages *possible* on LoRa, not guaranteed. With ~10% frame loss
on the simulated LoRa profile, a 5-fragment message loses at least one
fragment ~40% of the time — and a lost fragment meant a lost message.
This module closes that gap: the receiver tells the sender exactly
which fragments it already has, and the sender resends only the
missing ones, up to a fixed number of attempts.

Design decisions (read before changing this file):

* **The ACK is a link-layer frame, not a packet.** A signed packet
  is ~175 bytes before any payload — a signed ACK carrying a bitmap
  would not fit a 200-byte LoRa frame. The ACK is therefore a tiny
  unsigned CBOR map of its own (51 bytes even for 128 fragments).
  That is a deliberate trade-off, not an oversight: an ACK is a
  *hint* about what arrived, not a statement the network trusts.
  A forged ACK can only make the sender stop retransmitting early —
  exactly the same damage as a malicious node silently dropping
  fragments, which the protocol already does not defend against
  (SPEC section 10). The *message itself* stays signed end to end:
  a forged ACK can never forge, alter, or deliver a message, and a
  forged fragment can never pass the CRC plus the packet signature.
  Authenticating ACKs is future work (it needs a lightweight
  per-link key; see ROADMAP.md).
* **Bitmap, not cumulative ACK.** A cumulative ACK ("I have everything
  up to fragment N") forces resending fragments the receiver already
  has whenever a middle fragment is lost. A bitmap says exactly which
  fragments arrived: bit ``i`` set means fragment ``i`` is held. For
  128 fragments the bitmap is 16 bytes — the ACK still fits a LoRa
  frame with room to spare (verified by the tests).
* **ACKs are flooded, like everything else.** There is no routing
  table, so an ACK cannot be addressed along a path — it is
  broadcast, and every node forwards a *new* ACK once (deduplicated
  by ``(packet_id, bitmap)``, bounded by a TTL of 5). The sender is
  the final recipient: a node never forwards an ACK for a packet it
  originated. A lost ACK is harmless: the sender simply resends the
  fragments its last ACK did not confirm, and a duplicate ACK is
  ignored (same bitmap, no new information).
* **The sender gives up cleanly.** After ``DEFAULT_MAX_ATTEMPTS``
  rounds (3), the sender stops, reports which fragments are still
  missing, and stores the packet in store-and-forward so a later
  ``retry_pending()`` can try again when the destination reappears.
  Giving up is a *result*, not a silent failure.
* **Only unicast fragmented packets are retransmitted.** Broadcasts
  have no single receiver to ACK them, and short packets that fit in
  one frame take the existing best-effort path unchanged. Reliable
  delivery is an opt-in API (``Node.send_text_reliable``), not a
  change to ``send_text``.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field

import cbor2

# CBOR map keys of an ACK frame (see the module docstring).
_ACK_MARKER = 1
_ACK_PACKET_ID = 2
_ACK_TOTAL = 3
_ACK_BITMAP = 4
_ACK_TTL = 5

#: Marker that identifies an ACK frame (a packet has the int ``2`` at
#: key 1, a fragment has ``"RMP-FRAG"`` — an ACK can never be mistaken
#: for either).
ACK_MARKER = "RMP-ACK"

#: Largest frame an ACK may occupy (the LoRa frame size, SPEC 6.3).
#: A bitmap ACK for the maximum 128 fragments is 51 bytes — far
#: inside the budget (verified by ``test_ack_frame_fits_lora``).
MAX_ACK_BYTES = 200

#: Hard cap on fragments an ACK can describe (same as fragmentation).
MAX_ACK_FRAGMENTS = 128

#: How many times the sender transmits (first try + resends) before
#: giving up and reporting failure.
DEFAULT_MAX_ATTEMPTS = 3

#: Seconds to wait for ACKs between attempts. The simulated medium
#: delivers synchronously, so in tests this is just a pause that lets
#: a real-time transport finish; real LoRa hops take 0.5–2 s each,
#: so deployments over more than one hop should raise it.
DEFAULT_ACK_WAIT_S = 0.2

#: Maximum hops an ACK travels (same bound as packet TTL).
MAX_ACK_TTL = 5

#: How many packets a node tracks at once (sender side) and how many
#: distinct ACKs it remembers for flood deduplication (receiver side).
#: Both are bounded so a flood of ACKs cannot grow memory without limit.
MAX_TRACKED_PACKETS = 64
MAX_SEEN_ACKS = 1_000


# ---------------------------------------------------------------------------
# Bitmap: which fragments have arrived
# ---------------------------------------------------------------------------

def bitmap_from_indices(indices: set[int], total: int) -> bytes:
    """Indices of received fragments -> compact bitmap bytes.

    Bit ``i`` (least-significant-bit first within each byte) is set
    when fragment ``i`` has arrived. ``total`` decides the length:
    ``ceil(total / 8)`` bytes, so 128 fragments need 16 bytes.
    """
    if total < 1 or total > MAX_ACK_FRAGMENTS:
        raise ValueError(f"total out of range: {total}")
    bitmap = bytearray((total + 7) // 8)
    for index in indices:
        if index < 0 or index >= total:
            raise ValueError(f"fragment index out of range: {index} of {total}")
        bitmap[index // 8] |= 1 << (index % 8)
    return bytes(bitmap)


def indices_from_bitmap(bitmap: bytes, total: int) -> set[int]:
    """Bitmap bytes -> set of received fragment indices.

    Bits past ``total`` must be zero — a bitmap claiming fragments
    that do not exist is malformed and rejected.
    """
    if total < 1 or total > MAX_ACK_FRAGMENTS:
        raise ValueError(f"total out of range: {total}")
    if len(bitmap) != (total + 7) // 8:
        raise ValueError(
            f"bitmap has {len(bitmap)} bytes, expected {(total + 7) // 8} "
            f"for {total} fragments"
        )
    received: set[int] = set()
    for index in range(total):
        if bitmap[index // 8] & (1 << (index % 8)):
            received.add(index)
    # Any bit past `total` in the last byte must be zero.
    excess_bits = len(bitmap) * 8 - total
    if excess_bits and bitmap[-1] >> (8 - excess_bits):
        raise ValueError("bitmap has bits set past the fragment count")
    return received


# ---------------------------------------------------------------------------
# ACK frame: encode / decode
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Ack:
    """One ACK frame: what the receiver of a fragmented packet holds."""

    packet_id: str  # hex (32 chars) of the original packet
    total: int  # total number of fragments of the original packet
    received: frozenset[int]  # indices of fragments held by the receiver
    ttl: int = MAX_ACK_TTL  # remaining hops (decreased on each forward)

    def bitmap(self) -> bytes:
        """This ACK's received set as bitmap bytes."""
        return bitmap_from_indices(set(self.received), self.total)

    def is_complete(self) -> bool:
        """True when the receiver holds every fragment."""
        return len(self.received) == self.total

    def missing(self) -> list[int]:
        """Indices the receiver is still missing, in order."""
        return [i for i in range(self.total) if i not in self.received]

    def forwarded(self) -> "Ack":
        """Copy with TTL decreased by 1, ready to forward."""
        return Ack(
            packet_id=self.packet_id,
            total=self.total,
            received=self.received,
            ttl=self.ttl - 1,
        )


def encode_ack(ack: Ack) -> bytes:
    """Encode an ACK frame as CBOR bytes (fits in a LoRa frame)."""
    return cbor2.dumps(
        {
            _ACK_MARKER: ACK_MARKER,
            _ACK_PACKET_ID: bytes.fromhex(ack.packet_id),
            _ACK_TOTAL: ack.total,
            _ACK_BITMAP: ack.bitmap(),
            _ACK_TTL: ack.ttl,
        }
    )


def decode_ack(raw: bytes) -> Ack:
    """Decode and validate one ACK frame (raises ValueError if invalid).

    Validation: CBOR map with the ``"RMP-ACK"`` marker, a 16-byte
    packet_id, ``1 <= total <= 128``, a bitmap of exactly the right
    length with no bits past ``total``, and a TTL within bounds.
    """
    try:
        data = cbor2.loads(raw)
    except Exception as exc:
        raise ValueError(f"ACK is not valid CBOR: {exc}") from exc
    if not isinstance(data, dict) or data.get(_ACK_MARKER) != ACK_MARKER:
        raise ValueError("not an ACK")
    try:
        packet_id_raw = data[_ACK_PACKET_ID]
        total = int(data[_ACK_TOTAL])
        bitmap = data[_ACK_BITMAP]
        ttl = int(data[_ACK_TTL])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"invalid ACK: {exc}") from exc
    if not isinstance(packet_id_raw, bytes) or len(packet_id_raw) != 16:
        raise ValueError("ACK packet_id must be 16 raw bytes")
    if not isinstance(bitmap, bytes):
        raise ValueError("ACK bitmap must be bytes")
    if ttl < 0 or ttl > MAX_ACK_TTL:
        raise ValueError(f"ACK TTL out of range: {ttl}")
    try:
        received = indices_from_bitmap(bitmap, total)
    except ValueError as exc:
        raise ValueError(f"invalid ACK bitmap: {exc}") from exc
    return Ack(
        packet_id=packet_id_raw.hex(),
        total=total,
        received=frozenset(received),
        ttl=ttl,
    )


def is_ack(raw: bytes) -> bool:
    """True if `raw` looks like an ACK frame (never raises).

    JSON packets start with ``{``; CBOR packets and fragments have a
    different value at key 1. Anything that fails to decode as an ACK
    is simply not one.
    """
    if not raw or raw[:1] == b"{":
        return False
    try:
        data = cbor2.loads(raw)
    except Exception:
        return False
    return isinstance(data, dict) and data.get(_ACK_MARKER) == ACK_MARKER


# ---------------------------------------------------------------------------
# Sender side: tracking what the receiver has confirmed
# ---------------------------------------------------------------------------

@dataclass
class DeliveryResult:
    """The outcome of a reliable send (``Node.send_text_reliable``).

    ``delivered`` is True only when the receiver confirmed every
    fragment. When False, ``missing`` lists the fragments still
    unconfirmed after the last attempt, and ``stored`` says whether
    the packet was kept in store-and-forward for a later retry.
    """

    packet_id: str
    delivered: bool
    attempts: int  # rounds actually transmitted (1 = first try only)
    fragments_sent: int  # fragments transmitted across all attempts
    missing: list[int] = field(default_factory=list)
    stored: bool = False
    note: str = ""


class AckTracker:
    """Tracks ACKs for packets this node sent reliably.

    One entry per packet: how many fragments it has, which ones the
    receiver confirmed, and whether it is complete. Entries are
    created before the first transmission (ACKs can arrive while the
    sender is still transmitting — the simulated medium delivers
    synchronously) and forgotten when the send finishes. Bounded:
    when full, the oldest entry is dropped.
    """

    def __init__(self, max_tracked: int = MAX_TRACKED_PACKETS):
        self.max_tracked = max_tracked
        self._lock = threading.Lock()
        self._states: dict[str, dict] = {}  # packet_id -> {"total", "received"}
        self._order: list[str] = []  # insertion order, for eviction

    def expect(self, packet_id: str, total: int) -> None:
        """Start tracking a packet (call before transmitting it)."""
        with self._lock:
            if packet_id not in self._states:
                if len(self._states) >= self.max_tracked:
                    oldest = self._order.pop(0)
                    self._states.pop(oldest, None)
                self._order.append(packet_id)
            self._states[packet_id] = {"total": total, "received": set()}

    def record(self, ack: Ack) -> bool:
        """Record an ACK. Returns True when it belongs to a packet
        this node is tracking (otherwise it is ignored — it is for
        someone else, or for a send that already finished)."""
        with self._lock:
            state = self._states.get(ack.packet_id)
            if state is None or ack.total != state["total"]:
                return False
            state["received"] |= set(ack.received)
            return True

    def is_complete(self, packet_id: str) -> bool:
        """True when every fragment of the packet has been confirmed."""
        with self._lock:
            state = self._states.get(packet_id)
            return bool(state) and len(state["received"]) >= state["total"]

    def missing(self, packet_id: str) -> list[int]:
        """Indices not yet confirmed for the packet (all of them when
        no ACK has arrived at all)."""
        with self._lock:
            state = self._states.get(packet_id)
            if state is None:
                return []
            return [
                i for i in range(state["total"]) if i not in state["received"]
            ]

    def received(self, packet_id: str) -> set[int]:
        """Indices confirmed so far for the packet (copy)."""
        with self._lock:
            state = self._states.get(packet_id)
            return set(state["received"]) if state else set()

    def forget(self, packet_id: str) -> None:
        """Stop tracking a packet (its send is over)."""
        with self._lock:
            if packet_id in self._states:
                del self._states[packet_id]
                self._order.remove(packet_id)

    def __contains__(self, packet_id: str) -> bool:
        with self._lock:
            return packet_id in self._states
