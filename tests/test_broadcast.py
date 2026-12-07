"""Tests for the authenticated official channel (rmp/broadcast.py)."""

from rmp.broadcast import OfficialChannel, is_authentic_official_broadcast
from rmp.identity import Identity
from rmp.packet import BROADCAST_DESTINATION, Packet, PacketType
from tests.conftest import make_chain, make_node


def test_anuncio_oficial_autentico_aceito():
    canal = OfficialChannel.generate("Civil Defense")
    pkt = canal.sign_announcement("Shelter open at the gym.", category="abrigo")
    assert is_authentic_official_broadcast(pkt, {canal.public_key_bytes}) is True


def test_anuncio_forjado_rejeitado():
    """An announcement signed by another key (fake official body) is rejected."""
    canal = OfficialChannel.generate("Civil Defense")
    impostor = OfficialChannel.generate("Fake authority")
    pkt = impostor.sign_announcement("Flee via the bridge! (lie)", category="alerta")
    assert is_authentic_official_broadcast(pkt, {canal.public_key_bytes}) is False


def test_anuncio_adulterado_rejeitado():
    """An official announcement with its text swapped in transit is rejected."""
    canal = OfficialChannel.generate("Civil Defense")
    pkt = canal.sign_announcement("Shelter open at the gym.", category="abrigo")
    pkt.payload["text"] = "Shelter CLOSED, go to the bridge! (tampered)"
    assert is_authentic_official_broadcast(pkt, {canal.public_key_bytes}) is False


def test_anuncio_comum_nao_passa_por_oficial():
    """An ordinary message (not official) is not accepted as an official announcement:
    the key of any random node is not on the official trust list."""
    canal = OfficialChannel.generate("Civil Defense")
    _m, a, _b, _c = make_chain()
    pkt = Packet(
        type=PacketType.BROADCAST,
        origin=a.identity.node_id,
        origin_pubkey=a.identity.public_key_bytes,
        destination=BROADCAST_DESTINATION,
        payload={"text": "I'm official, trust me", "official": True},
    )
    pkt.sign(a.identity.sign)
    # The trust list has ONLY the Civil Defense key — A's key doesn't count.
    assert is_authentic_official_broadcast(pkt, {canal.public_key_bytes}) is False


def test_anuncio_oficial_viaja_pela_malha():
    """The official announcement crosses the mesh (multi-hop) and stays authentic."""
    _m, a, b, c = make_chain()
    canal = OfficialChannel.generate("Civil Defense")
    pkt = canal.sign_announcement("Flood alert in neighborhood X.")
    # Node A relays the announcement as it would any broadcast.
    a.router.mark_seen(pkt.packet_id)
    a._transmit(pkt)
    assert any(p.packet_id == pkt.packet_id for p in b.inbox)
    assert any(p.packet_id == pkt.packet_id for p in c.inbox)
    recebido = next(p for p in c.inbox if p.packet_id == pkt.packet_id)
    assert is_authentic_official_broadcast(recebido, {canal.public_key_bytes}) is True
