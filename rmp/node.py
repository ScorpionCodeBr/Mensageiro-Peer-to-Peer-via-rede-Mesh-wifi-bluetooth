"""RMP node: a participant in the mesh network (SPEC, section 7).

The node brings all the pieces together:
* `Identity` — who I am (keys + node_id);
* `Router` — what to do with each packet that arrives;
* `PacketStore` — packets kept for delivery later;
* transports — where packets go out (simulated medium and/or real TCP).

A node can live in two "worlds" at the same time: the simulated medium
(for tests and for the demo) and the real TCP network on localhost (so
two terminals can talk for real). In v0.6, real radio transports
(BLE / Wi-Fi Direct on Android) join here, in the same place.
"""

from __future__ import annotations

import base64
import json
import threading
import time
from typing import Callable

from rmp import crypto
from rmp.ack import (
    DEFAULT_ACK_WAIT_S,
    DEFAULT_MAX_ATTEMPTS,
    MAX_SEEN_ACKS,
    Ack,
    AckTracker,
    DeliveryResult,
    decode_ack,
    encode_ack,
    is_ack,
)
from rmp.broadcast import OfficialChannel  # noqa: F401  (re-exported for convenience)
from rmp.fragment import (
    FragmentReassembler,
    decode_fragment,
    fragment_bytes,
    is_fragment,
    needs_fragmentation,
)
from rmp.identity import Identity
from rmp.packet import BROADCAST_DESTINATION, Packet, PacketType
from rmp.presence import (
    DEFAULT_BEACON_INTERVAL_S,
    Beacon,
    NeighborTable,
    is_beacon,
)
from rmp.router import Router
from rmp.store import PacketStore
from rmp.transports import (
    LOOPBACK,
    LORA,
    LoopbackTCPTransport,
    SimulatedMedium,
    TransportProfile,
)

#: How many completed fragmented packets a node remembers (to answer
#: a late duplicate fragment with a full ACK instead of starting a
#: pointless new reassembly — see `_handle_fragment`).
MAX_COMPLETED_FRAGMENTS = 256


class Node:
    """A node in the mesh network."""

    def __init__(
        self,
        identity: Identity,
        medium: SimulatedMedium | None = None,
        profiles: list[TransportProfile] | None = None,
        store: PacketStore | None = None,
        on_message: Callable[[Packet], None] | None = None,
        presence: NeighborTable | None = None,
    ):
        self.identity = identity
        self.medium = medium
        # Simulated transports active on this node (default: Wi-Fi Direct).
        self.profiles = profiles if profiles is not None else []
        self.store = store if store is not None else PacketStore()
        self.on_message = on_message
        self.inbox: list[Packet] = []  # messages delivered to this node
        self.neighbors: set[str] = set()  # nodes we have heard something from
        # Neighbors discovered by signed presence beacon (v0.5, see
        # presence.py): direct radio range, with expiry. `neighbors`
        # above is kept as the plain set for backward compatibility and
        # is kept in sync with this table (see prune_neighbors).
        self.presence = presence if presence is not None else NeighborTable()
        # X25519 public keys learned from beacons, by node_id: the
        # automatic E2EE key exchange (v0.5). A key is removed when its
        # neighbor expires (see prune_neighbors).
        self._contact_keys: dict[str, bytes] = {}
        # Counter of the beacons this node sent (starts at 1, strictly
        # increasing; restarts at 1 if the node restarts — see
        # presence.py).
        self._beacon_counter = 0
        self._beacon_thread: threading.Thread | None = None
        self._beacon_stop: threading.Event | None = None
        self.trusted_official_keys: set[bytes] = set()  # accepted official keys
        # Fragments of large packets arriving over LoRa are reassembled
        # here, before the router sees anything (see fragment.py).
        self._reassembler = FragmentReassembler()
        # ACKs for fragmented packets this node sent reliably
        # (v0.4, see ack.py): which fragments the receiver confirmed.
        self._ack_tracker = AckTracker()
        # ACK frames already seen, as (packet_id, bitmap) — a node
        # forwards each distinct ACK once (flood deduplication).
        self._seen_acks: dict[tuple[str, bytes], None] = {}
        # Fragmented packets already completed and delivered, as
        # packet_id -> total fragments. A late duplicate fragment
        # (the sender never saw our "complete" ACK) gets a full ACK
        # back instead of starting a new reassembly.
        self._completed_fragments: dict[str, int] = {}
        # Last bitmap ACKed per packet, so a duplicate fragment does
        # not trigger a repeat ACK with the same information.
        self._last_ack_sent: dict[str, frozenset[int]] = {}
        # RLock (not a plain Lock): transmission is synchronous and a packet
        # can come back to this same node during its own send (A→B→A); with
        # a plain Lock that would deadlock forever; with an RLock, the same
        # thread can re-enter.
        self._lock = threading.RLock()
        self._tcp: LoopbackTCPTransport | None = None
        self._tcp_peers: dict[str, str] = {}  # "host:port" -> known node_id
        self._tcp_known_ids: set[str] = set()  # node_ids already heard via TCP
        self.router = Router(
            node_id=self.node_id,
            deliver_fn=self._deliver,
            transmit_fn=self._transmit,
            store=self.store,
        )
        if medium is not None:
            medium.register(self, 0.0, 0.0)

    # -- identity --------------------------------------------------------

    @property
    def node_id(self) -> str:
        return self.identity.node_id

    @property
    def short_id(self) -> str:
        return self.identity.short_id

    # -- sending (application) ------------------------------------------------

    def _create_packet(
        self, pkt_type: PacketType, destination: str, payload: dict
    ) -> Packet:
        """Build and sign a new packet, with origin = this node."""
        packet = Packet(
            type=pkt_type,
            origin=self.node_id,
            origin_pubkey=self.identity.public_key_bytes,
            destination=destination,
            payload=payload,
        )
        packet.sign(self.identity.sign)
        return packet

    def _send(self, packet: Packet) -> set[str]:
        """Originate a packet: mark it as seen (so it is not reprocessed
        when it comes back through the mesh) and transmit it on all
        transports."""
        with self._lock:
            self.router.mark_seen(packet.packet_id)
            return self._transmit(packet)

    def _text_payload(self, text: str, encrypt_to: bytes | None) -> dict:
        """Payload of a TEXT packet (shared by send_text and
        send_text_reliable). If `encrypt_to` is the recipient's X25519
        public key, the text is encrypted end to end (only the
        recipient can read it). Without it, the text travels readable
        to any node that relays it — signed, but not confidential.
        (Since v0.5, `encrypt_to` is usually filled in automatically
        from the key learned from the recipient's beacon — see
        `_encryption_key_for`; the manual out-of-band key still works
        exactly as before.)"""
        if encrypt_to is not None:
            envelope = crypto.encrypt_for(encrypt_to, text.encode("utf-8"))
            return {
                "encrypted": True,
                "ephemeral_pubkey": base64.b64encode(envelope["ephemeral_pubkey"]).decode(),
                "nonce": base64.b64encode(envelope["nonce"]).decode(),
                "ciphertext": base64.b64encode(envelope["ciphertext"]).decode(),
            }
        return {"encrypted": False, "text": text}

    def _encryption_key_for(
        self, destination: str, encrypt_to: bytes | None
    ) -> bytes | None:
        """The X25519 key to encrypt a message to `destination` with.

        An explicit key (out-of-band exchange, v0.1) always wins. When
        none is given, the key learned from the destination's beacon
        is used (automatic E2EE, v0.5) — so the first message to a
        newly discovered neighbor is already encrypted, with no manual
        step. Returns None when no key is known: the message then
        travels readable (signed, but not confidential).
        """
        if encrypt_to is not None:
            return encrypt_to
        return self._contact_keys.get(destination)

    def send_text(
        self,
        destination: str,
        text: str,
        encrypt_to: bytes | None = None,
    ) -> Packet:
        """Send a text message to a node (best-effort: no ACK, no
        retransmission — see `send_text_reliable` for the reliable
        variant over LoRa).

        When `encrypt_to` is not given and the destination's X25519
        key was learned from its beacon (v0.5), the message is
        encrypted automatically.
        """
        payload = self._text_payload(
            text, self._encryption_key_for(destination, encrypt_to)
        )
        packet = self._create_packet(PacketType.TEXT, destination, payload)
        self._send(packet)
        return packet

    def send_text_reliable(
        self,
        destination: str,
        text: str,
        encrypt_to: bytes | None = None,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        ack_wait_s: float = DEFAULT_ACK_WAIT_S,
    ) -> tuple[Packet, DeliveryResult]:
        """Send a text message with ACK and retransmission over LoRa
        (v0.4, SPEC section 6.6). Returns ``(packet, result)``.

        The receiver ACKs the fragments it holds (bitmap ACK); this
        node resends only the missing ones, up to `max_attempts`
        rounds with exponential backoff (`ack_wait_s`, doubled each
        round). After the last attempt it gives up, reports which
        fragments are still missing, and stores the packet in
        store-and-forward for a later `retry_pending()`.

        Only fragmented unicast packets over LoRa take the reliable
        path. Anything else — no LoRa transport, or a packet that
        fits in one LoRa frame — is sent best-effort exactly like
        `send_text`, and the result says so (`delivered` False with
        a note): a single frame has no fragments to retransmit, and
        there is nothing to ACK that the sender does not already know.

        Like `send_text`, encrypts automatically when the destination's
        key was learned from its beacon and no explicit key is given.
        """
        payload = self._text_payload(
            text, self._encryption_key_for(destination, encrypt_to)
        )
        packet = self._create_packet(PacketType.TEXT, destination, payload)
        result = self.send_reliable(
            packet, max_attempts=max_attempts, ack_wait_s=ack_wait_s
        )
        return packet, result

    def send_reliable(
        self,
        packet: Packet,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        ack_wait_s: float = DEFAULT_ACK_WAIT_S,
    ) -> DeliveryResult:
        """Reliably send an already built (signed) packet over LoRa.

        The reliable path only applies when the packet needs
        fragmentation on a LoRa transport; otherwise the packet is
        sent best-effort (see `send_text_reliable`). The tracker entry
        is created *before* the first transmission: on the simulated
        medium, ACKs arrive synchronously while transmitting, so a
        tracker created afterwards would miss them.
        """
        lora = next((p for p in self.profiles if p.name == LORA.name), None)
        if lora is None or self.medium is None:
            self._send(packet)
            return DeliveryResult(
                packet.packet_id, False, 0, 0,
                note="no LoRa transport: sent best-effort, delivery unknown",
            )
        cbor = packet.to_cbor()
        if not needs_fragmentation(cbor, lora.max_payload_bytes):
            self._send(packet)
            return DeliveryResult(
                packet.packet_id, False, 0, 0,
                note="packet fits one LoRa frame: sent best-effort, delivery unknown",
            )
        fragments = fragment_bytes(
            cbor,
            packet.packet_id,
            lora.max_payload_bytes,
            destination=packet.destination,
        )
        total = len(fragments)
        self.router.mark_seen(packet.packet_id)
        self._ack_tracker.expect(packet.packet_id, total)
        fragments_sent = 0
        attempts_used = 0
        try:
            for attempt in range(1, max_attempts + 1):
                attempts_used = attempt
                missing = self._ack_tracker.missing(packet.packet_id)
                if not missing:
                    break
                self._transmit_fragments(
                    lora, fragments, missing, packet.packet_id
                )
                fragments_sent += len(missing)
                if self._ack_tracker.is_complete(packet.packet_id):
                    break
                # Wait for ACKs before the next round. On the
                # synchronous simulated medium they already arrived
                # during transmission; the pause is for real-time
                # transports, where a frame takes time to travel.
                # No pause after the last attempt: there is no next round.
                if attempt < max_attempts:
                    time.sleep(ack_wait_s * (2 ** (attempt - 1)))
            if self._ack_tracker.is_complete(packet.packet_id):
                return DeliveryResult(
                    packet.packet_id, True, attempts_used, fragments_sent
                )
            missing = self._ack_tracker.missing(packet.packet_id)
            # Give up: keep the packet in store-and-forward so a later
            # retry_pending() can try again when the destination
            # reappears, instead of dropping it silently.
            stored = self.store.add(packet)
            return DeliveryResult(
                packet.packet_id,
                False,
                attempts_used,
                fragments_sent,
                missing=missing,
                stored=stored,
                note=(
                    f"gave up after {max_attempts} attempts; "
                    f"{len(missing)} of {total} fragments unconfirmed"
                ),
            )
        finally:
            self._ack_tracker.forget(packet.packet_id)

    def _transmit_fragments(
        self,
        profile: TransportProfile,
        fragments: list[bytes],
        indices: list[int],
        packet_id: str,
    ) -> set[str]:
        """Transmit only the selected fragments on one transport.

        Used by the reliable sender: round 1 sends all fragments,
        later rounds send only the ones the receiver has not ACKed.
        Returns the node_ids that received at least one fragment.
        """
        reached: set[str] = set()
        if self.medium is not None:
            for index in indices:
                reached |= self.medium.transmit(
                    self.node_id, profile, fragments[index], packet_id
                )
        return reached

    def send_location(
        self, destination: str, latitude: float, longitude: float, note: str = ""
    ) -> Packet:
        """Send a location (latitude/longitude) to a node."""
        packet = self._create_packet(
            PacketType.LOCATION,
            destination,
            {"latitude": latitude, "longitude": longitude, "note": note},
        )
        self._send(packet)
        return packet

    def send_sos(
        self, message: str, latitude: float | None = None, longitude: float | None = None
    ) -> Packet:
        """Send an SOS as broadcast: every node receives and relays it.

        The SOS has conceptual priority (in v0.1 it is a broadcast like
        any other — queue prioritization is future work), but it already
        carries optional location for the rescue.
        """
        payload: dict = {"text": message}
        if latitude is not None and longitude is not None:
            payload["latitude"] = latitude
            payload["longitude"] = longitude
        packet = self._create_packet(PacketType.SOS, BROADCAST_DESTINATION, payload)
        self._send(packet)
        return packet

    def decrypt_text(self, packet: Packet) -> str:
        """Decrypt the text of an encrypted TEXT packet, addressed to this node."""
        payload = packet.payload
        if not payload.get("encrypted"):
            return payload.get("text", "")
        envelope = {
            "ephemeral_pubkey": base64.b64decode(payload["ephemeral_pubkey"]),
            "nonce": base64.b64decode(payload["nonce"]),
            "ciphertext": base64.b64decode(payload["ciphertext"]),
        }
        return crypto.decrypt_with(self.identity.encryption_key, envelope).decode("utf-8")

    # -- receiving -------------------------------------------------------

    def receive(self, raw: bytes, via: str = "", from_node: str | None = None) -> str:
        """Receive raw bytes from a transport and hand them to the router.

        Returns the router's decision ("delivered", "relayed", "stored",
        "duplicate", "invalid", "dropped"), "fragment" when a fragment
        arrived but the packet is not complete yet, "ack" when an ACK
        frame arrived, or "beacon" when a presence beacon arrived.
        Malformed packets or ones with an invalid signature are
        discarded silently — no reply to the sender, so as not to give
        information to attackers.
        """
        with self._lock:
            # ACK frames first: they are not packets — record them
            # (sender side) and flood them onward (see _handle_ack).
            if is_ack(raw):
                self._handle_ack(raw)
                return "ack"
            # Presence beacons (v0.5): signed "I'm here" frames from a
            # direct neighbor. They are never relayed — a beacon only
            # proves the sender is in direct radio range.
            if is_beacon(raw):
                self._handle_beacon(raw)
                return "beacon"
            # Fragments: reassemble the whole packet before the
            # router sees anything. The signature is verified on the
            # reassembled packet, never on a single fragment.
            if is_fragment(raw):
                return self._handle_fragment(raw, from_node)
            try:
                packet = Packet.from_bytes(raw)
            except ValueError:
                return "invalid"
            return self._handle_packet(packet, from_node)

    def _note_neighbor(self, from_node: str | None) -> None:
        """Record that `from_node` spoke to us. A neighbor that
        (re)appears is a chance to deliver what was stored for it."""
        if not from_node:
            return
        is_new = from_node not in self.neighbors
        self.neighbors.add(from_node)
        if is_new:
            self.router.retry_pending(from_node)

    def _handle_packet(self, packet: Packet, from_node: str | None) -> str:
        """A fully decoded packet: note the neighbor, then route it."""
        self._note_neighbor(from_node)
        return self.router.handle(packet)

    # -- presence beacons (v0.5, SPEC section 4.4) --------------------------

    def send_beacon(self) -> Beacon:
        """Announce this node to direct neighbors: a signed beacon with
        this node's X25519 public key, broadcast on all simulated radio
        transports (never over TCP — TCP peers are not radio neighbors).
        Neighbors that hear it discover this node and can encrypt
        messages to it automatically. Returns the beacon that was sent
        (with its counter, so tests can track it)."""
        with self._lock:
            self.prune_neighbors()
            self._beacon_counter += 1
            beacon = Beacon.create(self.identity, self._beacon_counter)
            self._broadcast_raw(
                beacon.to_bytes(), f"beacon:{self.node_id}:{beacon.counter}"
            )
            return beacon

    def start_beaconing(
        self, interval_s: float = DEFAULT_BEACON_INTERVAL_S
    ) -> None:
        """Send a beacon every `interval_s` seconds, in the background
        (daemon thread). Calling it twice does nothing the second time;
        `stop_beaconing()` ends it. A failed beacon never kills the
        node: it is skipped and the next one is still sent."""
        with self._lock:
            if self._beacon_thread is not None and self._beacon_thread.is_alive():
                return
            self._beacon_stop = threading.Event()
            stop = self._beacon_stop

            def _loop() -> None:
                while not stop.wait(interval_s):
                    try:
                        self.send_beacon()
                    except Exception:
                        continue

            self._beacon_thread = threading.Thread(target=_loop, daemon=True)
            self._beacon_thread.start()

    def stop_beaconing(self) -> None:
        """Stop the background beacon thread (see `start_beaconing`)."""
        with self._lock:
            if self._beacon_stop is not None:
                self._beacon_stop.set()
            thread = self._beacon_thread
            self._beacon_thread = None
            self._beacon_stop = None
        if thread is not None:
            thread.join(timeout=2)

    def prune_neighbors(self, now: float | None = None) -> list[str]:
        """Remove neighbors silent for longer than the expiry time (see
        `NeighborTable`) — and drop their learned encryption keys with
        them, so automatic encryption stops for a node that is gone.
        Returns the removed node_ids. Also keeps the plain `neighbors`
        set in sync with the presence table."""
        removed = self.presence.prune(now)
        for node_id in removed:
            self.neighbors.discard(node_id)
            self._contact_keys.pop(node_id, None)
        return removed

    def known_encryption_key(self, node_id: str) -> bytes | None:
        """The X25519 public key learned from `node_id`'s beacon, or
        None when the node was never discovered (or has expired)."""
        return self._contact_keys.get(node_id)

    def _handle_beacon(self, raw: bytes) -> None:
        """A beacon frame arrived: validate it (signature, counter,
        rate limit — see `NeighborTable.update`) and, when accepted,
        record the neighbor and its X25519 key for automatic E2EE. A
        forged, replayed, or rate-limited beacon is dropped silently.
        Beacons are never relayed: presence means direct radio range."""
        try:
            beacon = Beacon.from_bytes(raw)
        except ValueError:
            return
        self.prune_neighbors()
        if self.presence.update(beacon) != "accepted":
            return
        is_new = beacon.node_id not in self.neighbors
        self.neighbors.add(beacon.node_id)
        self._contact_keys[beacon.node_id] = beacon.encryption_pubkey
        if is_new:
            self.router.retry_pending(beacon.node_id)

    # -- ACKs (v0.4, SPEC section 6.6) ---------------------------------------

    def _broadcast_raw(self, raw: bytes, packet_id: str) -> None:
        """Transmit raw bytes (an ACK frame) on all simulated
        transports. ACK deliveries are recorded by the medium under
        the original packet_id, like the fragments they answer."""
        if self.medium is not None:
            for profile in self.profiles:
                if len(raw) > profile.max_payload_bytes:
                    continue  # never send a frame a transport cannot carry
                self.medium.transmit(self.node_id, profile, raw, packet_id)

    def _remember_ack(self, key: tuple[str, bytes]) -> None:
        """Remember a forwarded ACK (bounded flood deduplication)."""
        self._seen_acks[key] = None
        while len(self._seen_acks) > MAX_SEEN_ACKS:
            self._seen_acks.pop(next(iter(self._seen_acks)))

    def _send_ack(self, ack: Ack) -> None:
        """Send an ACK frame for a fragmented packet (partial or
        complete). Marks it as seen first, so the copy that comes back
        through the flood is not forwarded again by this node."""
        self._remember_ack((ack.packet_id, ack.bitmap()))
        self._broadcast_raw(encode_ack(ack), ack.packet_id)

    def _handle_ack(self, raw: bytes) -> None:
        """An ACK frame arrived: record it if it answers a packet this
        node sent reliably, then flood it onward once — unless this
        node is its final recipient (it originated the packet) or its
        TTL is spent. A malformed ACK is ignored silently; a duplicate
        ACK (same packet, same bitmap) is ignored too."""
        try:
            ack = decode_ack(raw)
        except ValueError:
            return
        key = (ack.packet_id, ack.bitmap())
        if key in self._seen_acks:
            return  # already forwarded this exact ACK
        self._remember_ack(key)
        self._ack_tracker.record(ack)
        if ack.packet_id in self._ack_tracker:
            return  # I originated the packet: the ACK ends here
        if ack.ttl <= 1:
            return  # last hop: no further forwarding
        self._broadcast_raw(encode_ack(ack.forwarded()), ack.packet_id)

    # -- fragments (v0.4 ACKs) ------------------------------------------------

    def _remember_completed(self, packet_id: str, total: int) -> None:
        """Remember a completed fragmented packet (bounded), so a late
        duplicate fragment gets a full ACK back instead of starting a
        pointless new reassembly."""
        self._completed_fragments[packet_id] = total
        while len(self._completed_fragments) > MAX_COMPLETED_FRAGMENTS:
            self._completed_fragments.pop(next(iter(self._completed_fragments)))

    def _handle_fragment(self, raw: bytes, from_node: str | None) -> str:
        """A fragment arrived. Returns "fragment" while the packet is
        incomplete, or the router's decision once it completes."""
        try:
            fragment = decode_fragment(raw)
        except ValueError:
            return "fragment"  # corrupt fragment: silently ignored
        # The destination already has this packet: the fragment is a
        # resend whose "complete" ACK was lost. Answer with a full
        # ACK instead of starting a new reassembly.
        if fragment.packet_id in self._completed_fragments:
            total = self._completed_fragments[fragment.packet_id]
            self._send_ack(
                Ack(fragment.packet_id, total, frozenset(range(total)))
            )
            return "fragment"
        completed = self._reassembler.add(raw)
        if completed is None:
            # Partial: if this fragment is for us, ACK what we hold
            # — but only when the bitmap changed, so a duplicate
            # fragment does not trigger a repeat ACK.
            if fragment.destination == self.node_id:
                snapshot = self._reassembler.snapshot(fragment.packet_id)
                if snapshot is not None:
                    total, received = snapshot
                    if self._last_ack_sent.get(fragment.packet_id) != received:
                        self._send_ack(Ack(fragment.packet_id, total, received))
                        self._last_ack_sent[fragment.packet_id] = received
            return "fragment"
        try:
            packet = Packet.from_bytes(completed)
        except ValueError:
            return "invalid"
        if packet.destination == self.node_id:
            # Remember the completion, then confirm it: the sender
            # stops retransmitting as soon as this ACK arrives.
            self._remember_completed(packet.packet_id, fragment.total)
            self._send_ack(
                Ack(
                    packet.packet_id,
                    fragment.total,
                    frozenset(range(fragment.total)),
                )
            )
        return self._handle_packet(packet, from_node)

    def _deliver(self, packet: Packet) -> None:
        """Local delivery: store in the inbox and notify the application."""
        self.inbox.append(packet)
        if self.on_message:
            self.on_message(packet)

    # -- transmission (the router calls this) ---------------------------------

    def _transmit(self, packet: Packet) -> set[str]:
        """Transmit a packet on all of this node's transports.

        Returns the node_ids that received the packet (according to the
        simulated medium and known TCP peers). The router uses this to
        decide whether it needs to store the packet for later.
        """
        raw = packet.to_bytes()
        reached: set[str] = set()
        if self.medium is not None:
            for profile in self.profiles:
                # LoRa frames are only 200 bytes: packets sent over LoRa
                # use the compact CBOR encoding (v0.2, see rmp/codec.py);
                # the other transports keep JSON. A CBOR packet that
                # still does not fit is split into fragments (see
                # rmp/fragment.py) — each fragment fits the frame, and
                # the receiver reassembles before routing.
                profile_raw = packet.to_cbor() if profile.name == LORA.name else raw
                if profile.name == LORA.name and needs_fragmentation(
                    profile_raw, profile.max_payload_bytes
                ):
                    for frag in fragment_bytes(
                        profile_raw,
                        packet.packet_id,
                        profile.max_payload_bytes,
                        destination=packet.destination,
                    ):
                        reached |= self.medium.transmit(
                            self.node_id, profile, frag, packet.packet_id
                        )
                else:
                    reached |= self.medium.transmit(
                        self.node_id, profile, profile_raw, packet.packet_id
                    )
        if self._tcp is not None:
            # TCP: an address cannot be mapped to a node_id with certainty
            # (an incoming connection uses an ephemeral port), so we use
            # an honest heuristic: if we managed to deliver to at least
            # one TCP peer and the destination has already spoken to us
            # via TCP before, we count it as reached. See SPEC, section 6.4.
            sent_ok = False
            for addr in list(self._tcp_peers):
                host, port = addr.rsplit(":", 1)
                if LoopbackTCPTransport.send(host, int(port), raw):
                    sent_ok = True
            if sent_ok and packet.destination in self._tcp_known_ids:
                reached.add(packet.destination)
        return reached

    # -- store-and-forward ---------------------------------------------------

    def retry_pending(self) -> dict[str, list[str]]:
        """Retry all stored packets, for every destination that has
        something pending. Returns {destination: [delivered packet_ids]}."""
        result: dict[str, list[str]] = {}
        for destination in list(self.store.destinations()):
            delivered = self.router.retry_pending(destination)
            if delivered:
                result[destination] = delivered
        return result

    # -- real TCP (localhost) ------------------------------------------------

    def start_tcp(self, port: int) -> None:
        """Start this node's real TCP server on the given port."""
        self._tcp = LoopbackTCPTransport(port, on_receive=self._on_tcp_receive)
        self._tcp.start()

    def stop_tcp(self) -> None:
        if self._tcp is not None:
            self._tcp.stop()
            self._tcp = None

    def add_tcp_peer(self, host: str, port: int) -> None:
        """Register a TCP peer (another node) to send to over TCP."""
        self._tcp_peers[f"{host}:{port}"] = ""

    def _on_tcp_receive(self, raw: bytes, via: str) -> None:
        """Packet that arrived over TCP: record who sent it and process it."""
        try:
            packet = Packet.from_bytes(raw)
        except ValueError:
            return
        self._tcp_known_ids.add(packet.origin)
        self.receive(raw, via=via, from_node=packet.origin)

    def __repr__(self) -> str:  # pragma: no cover - debugging
        name = f" {self.identity.name!r}" if self.identity.name else ""
        return f"Node({self.short_id}...{name})"
