"""RMP node: a participant in the mesh network (SPEC, section 7).

The node brings all the pieces together:
* `Identity` — who I am (keys + node_id);
* `Router` — what to do with each packet that arrives;
* `PacketStore` — packets kept for delivery later;
* transports — where packets go out (simulated medium and/or real TCP).

A node can live in two "worlds" at the same time: the simulated medium
(for tests and for the demo) and the real TCP network on localhost (so
two terminals can talk for real). In v0.2, real radio transports
(BLE / Wi-Fi Direct on Android) join here, in the same place.
"""

from __future__ import annotations

import base64
import json
import threading
from typing import Callable

from rmp import crypto
from rmp.broadcast import OfficialChannel  # noqa: F401  (re-exported for convenience)
from rmp.fragment import FragmentReassembler, fragment_bytes, is_fragment, needs_fragmentation
from rmp.identity import Identity
from rmp.packet import BROADCAST_DESTINATION, Packet, PacketType
from rmp.router import Router
from rmp.store import PacketStore
from rmp.transports import (
    LOOPBACK,
    LORA,
    LoopbackTCPTransport,
    SimulatedMedium,
    TransportProfile,
)


class Node:
    """A node in the mesh network."""

    def __init__(
        self,
        identity: Identity,
        medium: SimulatedMedium | None = None,
        profiles: list[TransportProfile] | None = None,
        store: PacketStore | None = None,
        on_message: Callable[[Packet], None] | None = None,
    ):
        self.identity = identity
        self.medium = medium
        # Simulated transports active on this node (default: Wi-Fi Direct).
        self.profiles = profiles if profiles is not None else []
        self.store = store if store is not None else PacketStore()
        self.on_message = on_message
        self.inbox: list[Packet] = []  # messages delivered to this node
        self.neighbors: set[str] = set()  # nodes we have heard something from
        self.trusted_official_keys: set[bytes] = set()  # accepted official keys
        # Fragments of large packets arriving over LoRa are reassembled
        # here, before the router sees anything (see fragment.py).
        self._reassembler = FragmentReassembler()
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

    def send_text(
        self,
        destination: str,
        text: str,
        encrypt_to: bytes | None = None,
    ) -> Packet:
        """Send a text message to a node.

        If `encrypt_to` is the recipient's X25519 public key, the text
        is encrypted end to end (only the recipient can read it). Without
        it, the text travels readable to any node that relays it — signed,
        but not confidential. (In v0.1, contacts' X25519 keys must be
        exchanged out of band; see SPEC, section 5.3.)
        """
        if encrypt_to is not None:
            envelope = crypto.encrypt_for(encrypt_to, text.encode("utf-8"))
            payload = {
                "encrypted": True,
                "ephemeral_pubkey": base64.b64encode(envelope["ephemeral_pubkey"]).decode(),
                "nonce": base64.b64encode(envelope["nonce"]).decode(),
                "ciphertext": base64.b64encode(envelope["ciphertext"]).decode(),
            }
        else:
            payload = {"encrypted": False, "text": text}
        packet = self._create_packet(PacketType.TEXT, destination, payload)
        self._send(packet)
        return packet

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
        "duplicate", "invalid", "dropped") or "fragment" when a fragment
        arrived but the packet is not complete yet. Malformed packets or
        ones with an invalid signature are discarded silently — no reply
        to the sender, so as not to give information to attackers.
        """
        with self._lock:
            # Fragments first: reassemble the whole packet before the
            # router sees anything. The signature is verified on the
            # reassembled packet, never on a single fragment.
            if is_fragment(raw):
                completed = self._reassembler.add(raw)
                if completed is None:
                    return "fragment"
                raw = completed
            try:
                packet = Packet.from_bytes(raw)
            except ValueError:
                return "invalid"
            if from_node:
                is_new = from_node not in self.neighbors
                self.neighbors.add(from_node)
                if is_new:
                    # A neighbor (re)appeared: try delivering what was stored for it.
                    self.router.retry_pending(from_node)
            return self.router.handle(packet)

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
                        profile_raw, packet.packet_id, profile.max_payload_bytes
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
