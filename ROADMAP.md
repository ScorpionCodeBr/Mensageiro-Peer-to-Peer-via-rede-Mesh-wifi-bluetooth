# Roadmap — ResilientMesh Protocol (RMP)

> This is the plan, not a promise. Each version is only considered ready
> when the tests pass and the SPEC tells the truth about what works.

## v0.1 — Proof of concept (✅ ready, Dec/2026)

* Signed JSON packet (Ed25519), `node_id` = hash of the public key.
* Controlled flooding routing (dedup + TTL + store-and-forward).
* E2EE (X25519 + ChaCha20-Poly1305) with manual key exchange.
* Transports: real TCP (localhost) + **simulated** Wi-Fi/BLE/LoRa.
* SOS broadcast, location, authenticated official channel.
* Signed payment intent + queue for future settlement.
* Demo A → B → C (multi-hop), SOS and store-and-forward.
* 61 pytest tests, honest SPEC, MIT LICENSE.

**Known limitations of v0.1:** JSON packet does not fit LoRa
(200 bytes) — fixed for short messages in v0.2 (CBOR, ~175 bytes);
no real radio; no presence beacons; no rate
limiting against DoS; no PKI/automatic key exchange.

## v0.2 — Compact packets (✅ ready, Dec/2026)

* **Compact binary encoding** (CBOR) — the packet is now
  ~175 bytes instead of ~515, so short messages fit LoRa (200 bytes);
  nodes send CBOR over LoRa and JSON elsewhere; the same signature
  verifies in both encodings.

## v0.3 — Fragmentation (✅ ready, Dec/2026)

* **Fragmentation with reassembly** — a CBOR packet larger
  than a LoRa frame is split into fragments of at most 200 bytes
  (150 bytes of payload + header with packet_id, index, total and
  CRC32) and reassembled before routing. Out-of-order fragments
  reassemble, duplicates are ignored, corrupt fragments are discarded
  by CRC, incomplete reassemblies expire after 60 s, and simultaneous
  reassemblies and total bytes are capped (DoS protection). The
  signature is verified on the reassembled whole packet. Measured: a
  500-character text (676 bytes as CBOR) crosses simulated LoRa in 5
  fragments; the largest text that crosses is 19,024 characters. Still
  missing: retransmission of lost fragments (no ACK yet) — fixed in
  v0.4.

## v0.4 — ACK and retransmission (✅ ready, Dec/2026)

* **Bitmap ACK and selective retransmission of lost fragments** —
  the receiver ACKs the fragments it holds (a tiny unsigned
  link-layer frame, 51 bytes even for 128 fragments) and the sender
  resends only the missing ones, up to 3 attempts with exponential
  backoff, then gives up with a clear result and stores the packet
  for a later retry. A lost ACK is harmless; a duplicate fragment is
  answered with a full ACK and delivered exactly once. Measured at
  10% frame loss, 500-character text, 10 seeds: best-effort 6/10,
  reliable 10/10. New API: `Node.send_text_reliable` /
  `Node.send_reliable`.
* **Fragment format change:** fragments now carry the destination
  `node_id`, so the destination can ACK a partial reassembly. The
  payload per fragment shrank from 150 to 118 bytes: a 500-character
  text now takes 6 fragments instead of 5, and the largest text that
  crosses is 14,928 characters instead of 19,024.
* 106 pytest tests, honest SPEC, demo with a lossy-LoRa scenario.

## v0.5 — Presence beacons (next)

Why beacons before real radio: two phones with a real radio but no
neighbor discovery and no automatic key exchange can only exchange
messages by hand — a demo, not a network. Beacons unlock both, and
they are pure protocol work, doable now, without hardware.

* **Signed presence beacons** (periodic "I'm here" announcement +
  X25519 public key) — the basis for automatic E2EE key exchange
  and neighbor discovery.
* Neighbor table with last-seen time and expiry.
* Automatic E2EE: a node learns the recipient's X25519 key from its
  beacon instead of needing it out of band.
* Beacon rate limiting and replay protection (signed, with a
  timestamp window).

## v0.6 — Real radio (Android)

* **Real BLE and Wi-Fi Direct on Android** (demo app):
  discovery, pairing, and packet exchange between two phones without
  internet.
* Field test: two real phones, without internet, exchanging messages
  at 30–100 m — including a long text over BLE with fragmentation
  and retransmission.

## v0.7 — LoRa and scale

* **Real LoRa** (external module via USB/Bluetooth or dedicated radio):
  text messages over kilometers, using the compact encoding from v0.2.
* **Routing at scale:** evaluate and, if approved, implement
  BATMAN, OLSR, or Babel as an alternative to flooding (which does not
  scale to thousands of nodes).
* **Basic DoS defenses:** per-node rate limiting, maximum queue size,
  dropping packets from abusive senders.
* **Key rotation and revocation** (official and node keys).
* **Authenticated ACKs** (lightweight per-link key) so a forged ACK
  can no longer suppress retransmission.
* Pilot with the municipal Civil Defense: official channel with a real
  key, tested in a disaster drill.

## v1.0 — Usable standard

* Specification frozen and peer-reviewed (cryptography and networks).
* Reference implementation in a portable language (Rust or Go) in
  addition to Python.
* Interoperability tested between independent implementations.
* Real pilot in a community: neighborhood mesh network running without
  internet for days.
* Documentation for adoption by platforms (WhatsApp, Telegram, banks).

## Ideas outside the roadmap (discuss first)

* Integration with existing mesh networks (e.g. Meshtastic) — interoperate
  instead of reinventing.
* Incentives for repeaters (fixed nodes in shops/schools).
* Formal standardization (IETF/IRTF or equivalent).
