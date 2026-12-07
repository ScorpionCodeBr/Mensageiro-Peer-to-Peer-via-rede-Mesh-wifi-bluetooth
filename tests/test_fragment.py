"""Tests for fragmentation with reassembly (rmp/fragment.py, SPEC 6.5).

The point: a 500-character text is 676 bytes as CBOR — it does not fit
a 200-byte LoRa frame. Split it into fragments, send them, put them
back together, and the original signed packet must arrive intact.
"""

import random

import pytest

from rmp import crypto
from rmp.codec import decode_packet
from rmp.fragment import (
    MAX_FRAGMENT_BYTES,
    Fragment,
    FragmentReassembler,
    decode_fragment,
    encode_fragment,
    fragment_bytes,
    is_fragment,
    needs_fragmentation,
)
from rmp.identity import Identity
from rmp.packet import Packet, PacketType
from rmp.transports import SimulatedMedium, TransportProfile
from tests.conftest import make_node

# A LoRa-like profile with no loss, so the end-to-end tests are
# deterministic (loss itself is covered in test_transports.py).
LORA_LOSSLESS = TransportProfile(
    name="lora", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.0, max_payload_bytes=200,
)


def _signed_long_packet(text_len=500, destination=None):
    """A signed TEXT packet with a long text; returns (identity, packet, cbor)."""
    ident = Identity.generate("sender")
    dest = destination if destination is not None else Identity.generate("dest").node_id
    pkt = Packet(
        type=PacketType.TEXT,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination=dest,
        payload={"encrypted": False, "text": "x" * text_len},
    )
    pkt.sign(ident.sign)
    return ident, pkt, pkt.to_cbor()


# ---------------------------------------------------------------------------
# Splitting and reassembly (pure fragment API)
# ---------------------------------------------------------------------------

def test_fragmentacao_texto_500_caracteres():
    """A 500-character text (676 bytes as CBOR) splits and reassembles exactly."""
    _ident, pkt, cbor = _signed_long_packet(500)
    assert len(cbor) == 676  # the measurement that motivated fragmentation
    assert needs_fragmentation(cbor)
    frags = fragment_bytes(cbor, pkt.packet_id)
    assert len(frags) == 5  # 676 bytes / 150 bytes per fragment
    assert all(len(f) <= MAX_FRAGMENT_BYTES for f in frags)
    assert all(is_fragment(f) for f in frags)
    assert not is_fragment(cbor)  # a whole packet is not a fragment

    reassembler = FragmentReassembler()
    assert reassembler.add(frags[0]) is None  # incomplete
    assert reassembler.add(frags[1]) is None
    assert reassembler.add(frags[2]) is None
    assert reassembler.add(frags[3]) is None
    rebuilt = reassembler.add(frags[4])
    assert rebuilt == cbor
    # The rebuilt packet decodes and its signature still verifies:
    # the signature covers the whole packet, never the fragments.
    restored = decode_packet(rebuilt)
    assert restored.payload["text"] == "x" * 500
    assert restored.verify(crypto.verify_signature)


def test_fragmentos_fora_de_ordem_remontam():
    """Fragments arriving in any order still reassemble."""
    _ident, pkt, cbor = _signed_long_packet(500)
    frags = fragment_bytes(cbor, pkt.packet_id)
    shuffled = list(reversed(frags))
    random.Random(42).shuffle(shuffled)
    reassembler = FragmentReassembler()
    for frag in shuffled[:-1]:
        assert reassembler.add(frag) is None
    assert reassembler.add(shuffled[-1]) == cbor


def test_fragmento_duplicado_nao_quebra_remontagem():
    """A duplicated fragment is ignored; the packet still completes."""
    _ident, pkt, cbor = _signed_long_packet(500)
    frags = fragment_bytes(cbor, pkt.packet_id)
    reassembler = FragmentReassembler()
    for frag in frags[:-1]:
        assert reassembler.add(frag) is None
        assert reassembler.add(frag) is None  # duplicate, still incomplete
    assert reassembler.add(frags[-1]) == cbor
    assert reassembler.pending_count() == 0  # completed, state freed


def test_fragmento_corrompido_e_descartado():
    """A fragment with a flipped byte fails the CRC and is discarded.

    The reassembly stays incomplete until the good copy of that
    fragment arrives — corruption never poisons the rebuilt packet.
    """
    _ident, pkt, cbor = _signed_long_packet(500)
    frags = fragment_bytes(cbor, pkt.packet_id)
    # Corrupt the data chunk of fragment 2: flip a byte inside the
    # chunk *in the encoded bytes* (the CRC stays as originally
    # computed, so it no longer matches the chunk). Re-encoding would
    # just recompute a valid CRC, so the corruption must happen on
    # the wire bytes — exactly like a bad radio frame.
    good = decode_fragment(frags[2])
    encoded = bytearray(frags[2])
    at = bytes(encoded).find(good.data)  # the chunk travels raw in CBOR
    assert at > 0
    encoded[at] ^= 0xFF
    corrupt = bytes(encoded)
    with pytest.raises(ValueError):
        decode_fragment(corrupt)  # CRC mismatch

    reassembler = FragmentReassembler()
    for frag in frags[:2]:
        assert reassembler.add(frag) is None
    assert reassembler.add(corrupt) is None  # corrupt: discarded
    assert reassembler.add(frags[3]) is None
    assert reassembler.add(frags[4]) is None
    assert reassembler.pending_count() == 1  # still waiting for fragment 2
    assert reassembler.add(frags[2]) == cbor  # good copy completes it


def test_fragmento_com_indice_invalido_rejeitado():
    """A fragment claiming an impossible index/total is rejected."""
    _ident, pkt, cbor = _signed_long_packet(500)
    frags = fragment_bytes(cbor, pkt.packet_id)
    good = decode_fragment(frags[0])
    # Same chunk, forged header: index 99 of 5.
    forged = encode_fragment(
        Fragment(good.packet_id, 99, 5, good.data)
    )
    with pytest.raises(ValueError):
        decode_fragment(forged)
    reassembler = FragmentReassembler()
    assert reassembler.add(forged) is None
    assert reassembler.pending_count() == 0


# ---------------------------------------------------------------------------
# Expiry and DoS limits
# ---------------------------------------------------------------------------

class FakeClock:
    """A clock the test moves forward by hand (no sleeping)."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_remontagem_incompleta_expira():
    """An incomplete reassembly is discarded after the timeout."""
    clock = FakeClock()
    reassembler = FragmentReassembler(timeout_seconds=60.0, clock=clock)
    _ident, pkt, cbor = _signed_long_packet(500)
    frags = fragment_bytes(cbor, pkt.packet_id)
    assert reassembler.add(frags[0]) is None
    assert reassembler.pending_count() == 1
    clock.now += 61.0
    assert reassembler.expire() == 1
    assert reassembler.pending_count() == 0
    # After expiry, the late fragments start a fresh reassembly — they
    # do not resurrect the expired one.
    assert reassembler.add(frags[1]) is None
    assert reassembler.pending_count() == 1
    # And a fragment arriving after expiry of its siblings is dropped
    # lazily on the next add, without any explicit expire() call.
    clock.now += 61.0
    assert reassembler.add(frags[2]) is None
    assert reassembler.pending_count() == 1  # only the new fragment's set


def test_limite_de_tamanho_total():
    """A packet whose fragments would exceed the memory budget is rejected."""
    reassembler = FragmentReassembler(max_total_bytes=300)
    _ident, pkt, cbor = _signed_long_packet(500)  # 676 bytes, 5 fragments
    frags = fragment_bytes(cbor, pkt.packet_id)
    assert reassembler.add(frags[0]) is None
    assert reassembler.add(frags[1]) is None  # 300 bytes held now
    assert reassembler.add(frags[2]) is None  # over budget: ignored
    assert reassembler.pending_count() == 1  # the partial is kept, not completed


def test_limite_de_remontagens_simultaneas():
    """When the reassembler is full, fragments of a new packet are ignored."""
    reassembler = FragmentReassembler(max_concurrent=2)
    packets = [_signed_long_packet(500) for _ in range(3)]
    frags_list = [fragment_bytes(cbor, pkt.packet_id) for _i, pkt, cbor in packets]
    assert reassembler.add(frags_list[0][0]) is None
    assert reassembler.add(frags_list[1][0]) is None
    assert reassembler.pending_count() == 2
    assert reassembler.add(frags_list[2][0]) is None  # no room: ignored
    assert reassembler.pending_count() == 2
    # Finishing one frees a slot for the third.
    for frag in frags_list[0][1:]:
        reassembler.add(frag)
    assert reassembler.pending_count() == 1
    assert reassembler.add(frags_list[2][0]) is None
    assert reassembler.pending_count() == 2


# ---------------------------------------------------------------------------
# End-to-end over simulated LoRa
# ---------------------------------------------------------------------------

def _lora_nodes():
    """Two nodes 50 m apart, LoRa only (lossless, 200-byte frames)."""
    medium = SimulatedMedium(seed=3)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    b = make_node("B", medium=medium, profiles=[LORA_LOSSLESS])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 50, 0)
    return medium, a, b


def test_texto_longo_atravessa_lora_fragmentado():
    """A 500-character text reaches the other node over simulated LoRa.

    Every frame on the wire is at most 200 bytes, the receiver gets
    the full text, and the signature verifies (the router would have
    discarded a forged or corrupted packet).
    """
    medium, a, b = _lora_nodes()
    text = "Emergency: we are stranded at the central square. " * 10
    assert len(text) == 500  # 50 chars x 10, plain ASCII like "x" * 500
    pkt = a.send_text(b.node_id, text)
    assert len(pkt.to_cbor()) == 676
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == text
    assert received[0].verify(crypto.verify_signature)
    # Proof the wire only carried small frames: every LoRa delivery
    # for this packet was a fragment of at most 200 bytes — the medium
    # itself rejects larger frames, so delivery proves fragmentation.
    assert medium.deliveries  # the medium recorded the transmissions


def test_texto_muito_longo_5000_caracteres():
    """A 5,000-character text (5,176 bytes as CBOR, 35 fragments) also crosses LoRa."""
    _medium, a, b = _lora_nodes()
    text = "z" * 5000
    pkt = a.send_text(b.node_id, text)
    assert len(pkt.to_cbor()) == 5176
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == text


def test_texto_curto_nao_fragmenta():
    """A short text over LoRa still travels as one packet, unfragmented."""
    _medium, a, b = _lora_nodes()
    pkt = a.send_text(b.node_id, "hi")
    assert not needs_fragmentation(pkt.to_cbor())
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == "hi"


def test_texto_longo_multihop_lora():
    """A long text crosses LoRa multi-hop: A -> B -> C, via fragments."""
    medium = SimulatedMedium(seed=5)
    a = make_node("A", medium=medium, profiles=[LORA_LOSSLESS])
    b = make_node("B", medium=medium, profiles=[LORA_LOSSLESS])
    c = make_node("C", medium=medium, profiles=[LORA_LOSSLESS])
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 60, 0)
    medium.set_position(c.node_id, 120, 0)
    # LoRa range here is 100 m (lossless profile), so A cannot reach C
    # directly — the fragments must hop through B, reassembling at each hop.
    text = "y" * 500
    pkt = a.send_text(c.node_id, text)
    received = [p for p in c.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == text
    assert received[0].verify(crypto.verify_signature)
    assert not any(
        rec.from_node == a.node_id and rec.to_node == c.node_id
        for rec in medium.deliveries
        if rec.packet_id == pkt.packet_id and rec.delivered
    ), "A must not deliver directly to C (out of range)"


def test_sos_longo_em_broadcast_lora():
    """A long SOS broadcast over LoRa reaches every node, reassembled."""
    _medium, a, b = _lora_nodes()
    text = "EMERGENCY " * 50  # 500 chars
    pkt = a.send_sos(text)
    assert len([p for p in a.inbox if p.packet_id == pkt.packet_id]) == 0  # own SOS not delivered to self
    received = [p for p in b.inbox if p.packet_id == pkt.packet_id]
    assert len(received) == 1
    assert received[0].payload["text"] == text
    assert received[0].type == PacketType.SOS


def test_remontagem_incompleta_nao_entrega():
    """While a fragment is missing, nothing is delivered to the router."""
    _medium, a, b = _lora_nodes()
    _ident, pkt, cbor = _signed_long_packet(500, destination=b.node_id)
    frags = fragment_bytes(cbor, pkt.packet_id)
    # Feed all fragments except one directly to B's receive path.
    for frag in frags[:-1]:
        assert b.receive(frag, via="lora", from_node=a.node_id) == "fragment"
    assert b.inbox == []
    assert b.receive(frags[-1], via="lora", from_node=a.node_id) == "delivered"
    assert len(b.inbox) == 1
