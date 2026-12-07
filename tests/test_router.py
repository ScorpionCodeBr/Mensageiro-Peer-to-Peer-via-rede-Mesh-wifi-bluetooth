"""Router tests: dedup, TTL, signature and multi-hop (rmp/router.py)."""

import pytest

from rmp import crypto
from rmp.identity import Identity
from rmp.packet import BROADCAST_DESTINATION, Packet, PacketType
from tests.conftest import make_chain, make_node


def _packet_from(ident, dest, text="hi", pkt_type=PacketType.TEXT, ttl=5):
    pkt = Packet(
        type=pkt_type,
        origin=ident.node_id,
        origin_pubkey=ident.public_key_bytes,
        destination=dest,
        payload={"text": text},
        ttl=ttl,
    )
    pkt.sign(ident.sign)
    return pkt


def test_dedup_mesmo_pacote_duas_vezes():
    """The same packet received twice is only processed once."""
    _m, a, b, _c = make_chain()
    pkt = _packet_from(a.identity, b.node_id)
    assert b.receive(pkt.to_bytes()) == "delivered"
    assert b.receive(pkt.to_bytes()) == "duplicate"
    assert len([p for p in b.inbox if p.packet_id == pkt.packet_id]) == 1


def test_ttl_zero_nao_retransmite():
    """A packet with TTL 0 that is not for me is dropped, not relayed."""
    _m, a, b, c = make_chain()
    pkt = _packet_from(a.identity, c.node_id, ttl=0)
    assert b.receive(pkt.to_bytes()) == "dropped"
    assert not any(p.packet_id == pkt.packet_id for p in c.inbox)


def test_ttl_maior_que_maximo_rejeitado():
    """A TTL inflated above the maximum is a sign of a forged packet: dropped."""
    _m, a, b, _c = make_chain()
    pkt = _packet_from(a.identity, b.node_id, ttl=99)
    assert b.receive(pkt.to_bytes()) == "invalid"


def test_assinatura_invalida_rejeitada():
    """A packet with an invalid signature is neither delivered nor relayed."""
    _m, a, b, c = make_chain()
    pkt = _packet_from(a.identity, c.node_id)
    pkt.payload["text"] = "forged on the way"
    assert b.receive(pkt.to_bytes()) == "invalid"
    assert not any(p.packet_id == pkt.packet_id for p in c.inbox)


def test_origem_falsa_rejeitada():
    """A packet whose origin doesn't match the public key is a forgery."""
    _m, a, b, _c = make_chain()
    outra = Identity.generate("forger")
    pkt = Packet(
        type=PacketType.TEXT,
        origin=a.identity.node_id,  # claims to be A...
        origin_pubkey=outra.public_key_bytes,  # ...but with someone else's key
        destination=b.node_id,
        payload={"text": "I'm A, trust me"},
    )
    pkt.sign(outra.sign)
    assert b.receive(pkt.to_bytes()) == "invalid"


def test_multi_hop_a_chega_a_c_via_b():
    """A cannot reach C; the message reaches C because B relays it."""
    medium, a, b, c = make_chain()
    pkt = a.send_text(c.node_id, "hi C")
    assert any(p.packet_id == pkt.packet_id for p in c.inbox)
    # B relayed to C (there is a B -> C delivery record)...
    assert any(
        rec.from_node == b.node_id and rec.to_node == c.node_id
        for rec in medium.deliveries
        if rec.packet_id == pkt.packet_id and rec.delivered
    )
    # ...and A never delivered directly to C.
    assert not any(
        rec.from_node == a.node_id and rec.to_node == c.node_id
        for rec in medium.deliveries
        if rec.packet_id == pkt.packet_id and rec.delivered
    )


def test_broadcast_sos_chega_a_todos():
    """An SOS broadcast is delivered to every node in the mesh."""
    _m, a, b, c = make_chain()
    pkt = a.send_sos("help")
    assert any(p.packet_id == pkt.packet_id for p in b.inbox)
    assert any(p.packet_id == pkt.packet_id for p in c.inbox)


def test_pacote_para_mim_nao_retransmitido():
    """A packet that reached its destination doesn't travel on (no pointless flooding)."""
    medium, a, b, c = make_chain()
    pkt = a.send_text(b.node_id, "only for B")
    assert any(p.packet_id == pkt.packet_id for p in b.inbox)
    assert not any(p.packet_id == pkt.packet_id for p in c.inbox)


def test_loop_nao_inunda_para_sempre():
    """In a mesh with a cycle (A-B-C-A), the packet dies by dedup/TTL:
    each node processes each packet at most once."""
    from rmp.transports import SimulatedMedium

    medium = SimulatedMedium(seed=3)
    a = make_node("A", medium=medium)
    b = make_node("B", medium=medium)
    c = make_node("C", medium=medium)
    # Triangle: all within range of each other (30 m, range 100 m).
    medium.set_position(a.node_id, 0, 0)
    medium.set_position(b.node_id, 30, 0)
    medium.set_position(c.node_id, 15, 26)
    pkt = a.send_text(c.node_id, "hi")
    assert any(p.packet_id == pkt.packet_id for p in c.inbox)
    # Each node saw the packet at most once (dedup worked).
    assert a.router.seen_count() == 1
    assert b.router.seen_count() == 1
    assert c.router.seen_count() == 1


def test_ttl_limita_saltos():
    """With TTL 1, the packet makes only one hop: B processes it (and relays with
    TTL 0), but C never receives it — the packet dies from exhausted TTL."""
    medium, a, b, c = make_chain()
    pkt = Packet(
        type=PacketType.TEXT,
        origin=a.identity.node_id,
        origin_pubkey=a.identity.public_key_bytes,
        destination=c.node_id,
        payload={"text": "short"},
        ttl=1,
    )
    pkt.sign(a.identity.sign)
    a.router.mark_seen(pkt.packet_id)
    a._transmit(pkt)
    assert b.router.seen_count() == 1  # B saw it and tried to relay
    assert not any(p.packet_id == pkt.packet_id for p in c.inbox)
