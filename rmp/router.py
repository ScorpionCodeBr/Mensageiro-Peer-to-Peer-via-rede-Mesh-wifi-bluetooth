"""RMP v0.1 routing: controlled flooding (SPEC, section 4).

Since there is no central server or routing table, the RMP uses the
simplest strategy that works in an emergency network: **controlled
flooding**. Each node that receives a packet does the following:

1. Have I seen this `packet_id` before? → Discard (it is a copy; prevents an infinite storm).
2. Is the signature valid and does the origin match the public key? → If not,
   discard (forged or corrupted packet).
3. Is the packet for me (or broadcast)? → Deliver to the application.
4. Is there TTL left? → Relay to all neighbors (except whoever sent it),
   with TTL decreased by 1.
5. Was the destination not reached by anyone? → Store it in store-and-forward
   to try again when the destination reappears.

Honest limits of this v0.1: flooding does not scale to thousands of nodes
(every message is relayed by almost everyone) and there is no "best
route" — there is only "it gets there by some path". For a small/medium
emergency network, that is acceptable; protocols like BATMAN/OLSR would
be the next step (see ROADMAP.md).
"""

from __future__ import annotations

from collections import deque
from typing import Callable

from rmp import crypto
from rmp.packet import BROADCAST_DESTINATION, DEFAULT_TTL, Packet

# How many packet_ids we remember for deduplication. When it fills up, the
# oldest ones are forgotten (a very old packet reappearing would be
# relayed again — unlikely, and the TTL would kill it quickly).
MAX_SEEN_IDS = 10_000


class Router:
    """Decides what to do with each received packet: deliver, relay,
    store for later or discard."""

    def __init__(
        self,
        node_id: str,
        deliver_fn: Callable[[Packet], None],
        transmit_fn: Callable[[Packet], set[str]],
        store=None,
    ):
        """
        node_id: this node's address.
        deliver_fn: called with packets addressed to this node (or broadcast).
        transmit_fn: called with packets to relay; returns the set
            of node_ids reached by the transmission (to know whether the
            destination was reached or whether it must be stored for later).
        store: PacketStore (optional) for store-and-forward.
        """
        self.node_id = node_id
        self._deliver = deliver_fn
        self._transmit = transmit_fn
        self.store = store
        self._seen: deque[str] = deque(maxlen=MAX_SEEN_IDS)
        self._seen_set: set[str] = set()

    # -- entry point -------------------------------------------------

    def handle(self, packet: Packet) -> str:
        """Process a received packet. Returns what was done:

        "duplicate" — we had already seen this packet; discarded.
        "invalid"   — invalid signature, fake origin or absurd TTL.
        "delivered" — it was for this node (and did not need relaying).
        "relayed"   — delivered (broadcast) and/or relayed onward.
        "stored"    — destination not reached; stored to try later.
        "dropped"   — TTL exhausted and it was not for this node.
        """
        # 1. Deduplication: each packet is processed only once per node.
        if packet.packet_id in self._seen_set:
            return "duplicate"
        self._remember(packet.packet_id)

        # 2. Basic validity: TTL within limits and origin consistent.
        if packet.ttl < 0 or packet.ttl > DEFAULT_TTL:
            return "invalid"
        if crypto.node_id_from_public_key(packet.origin_pubkey) != packet.origin:
            return "invalid"  # origin does not match the key: forgery
        if not packet.verify(crypto.verify_signature):
            return "invalid"  # invalid signature: altered or forged

        # TTL = maximum number of hops (transmissions). A packet arriving
        # with TTL 0 has already used all its hops — it is discarded even
        # if it is for this node (whoever relayed it last already knew it
        # would go no further). With TTL 1, the packet takes 1 hop and stops.
        if packet.ttl <= 0:
            return "dropped"

        is_mine = packet.destination == self.node_id
        is_broadcast = packet.destination == BROADCAST_DESTINATION

        # 3. Local delivery (unicast to me, or broadcast/SOS to everyone).
        if is_mine or is_broadcast:
            self._deliver(packet)

        # 4. Relay, if there is anywhere to send it.
        if is_mine:
            return "delivered"  # reached its destination; no need to go on

        reached = self._transmit(packet.forwarded())

        # 5. Store-and-forward: specific destination nobody reached.
        if (
            not is_broadcast
            and self.store is not None
            and packet.destination not in reached
        ):
            self.store.add(packet)
            return "stored"
        return "relayed"

    def retry_pending(self, destination: str) -> list[str]:
        """Retry delivering the stored packets for `destination`.

        Called when a neighbor reappears (or periodically). Returns the
        list of packet_ids that were delivered successfully — the rest
        stay stored for the next attempt.
        """
        if self.store is None:
            return []
        delivered: list[str] = []
        for packet in self.store.pending_for(destination):
            self.store.mark_attempt(packet.packet_id)
            reached = self._transmit(packet.forwarded())
            if destination in reached:
                self.store.remove(packet.packet_id)
                delivered.append(packet.packet_id)
        return delivered

    # -- utilities -------------------------------------------------------

    def mark_seen(self, packet_id: str) -> None:
        """Mark a packet_id as seen (used for packets this node itself
        originated, so it does not process its own message when it comes
        back through the mesh)."""
        self._remember(packet_id)

    def _remember(self, packet_id: str) -> None:
        """Mark a packet_id as seen, forgetting the oldest one if full."""
        if len(self._seen) == self._seen.maxlen:
            oldest = self._seen.popleft()
            self._seen_set.discard(oldest)
        self._seen.append(packet_id)
        self._seen_set.add(packet_id)

    def seen_count(self) -> int:
        """How many distinct packets this node has seen (useful for debugging)."""
        return len(self._seen_set)
