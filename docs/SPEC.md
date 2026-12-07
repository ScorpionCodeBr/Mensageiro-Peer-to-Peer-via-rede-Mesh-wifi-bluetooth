# ResilientMesh Protocol (RMP) Specification — v0.5

> **Status:** working proof of concept. This specification describes what
> v0.5 **actually does** — and marks with ⚠️ what it **does not** do yet.
> Nothing here is a promise: every claim has a test in `tests/` or a
> demonstration in `scripts/demo_mesh.py`. v0.1 behavior is preserved
> except where the changelog (section 13) says otherwise.

Official language of the project: **English**.

---

## 1. Vision and principles

RMP is an open, decentralized hybrid mesh messaging protocol
(Wi-Fi / Bluetooth / LoRa) for emergencies: when cellular networks and the
internet go down, people's own devices form the network.

Principles (unchanged since v0.1):

1. **No central server.** There is no registration, login, or central
   authority to send messages. Identity is the public key.
2. **Always signed.** Every packet is signed. A message without a valid
   signature is garbage and is discarded.
3. **Simplicity before scale.** Routing is controlled flooding —
   simple, robust, and sufficient for small and medium emergency networks.
4. **Honesty about limits.** What does not work is written down (see
   section 10). An emergency protocol that exaggerates is dangerous.

---

## 2. Packet format

The packet is a **JSON UTF-8** object with the fields below (version 1).
JSON was chosen in v0.1 for being readable, auditable, and easy to
implement in any language — at the cost of larger packets. Since v0.2
there is a second, compact encoding — **CBOR, version 2** (section 2.2)
— for transports with small frames (LoRa). The logical packet is the
same in both encodings, and the signature verifies in both.

| Field | Type | Description |
|---|---|---|
| `version` | int | Wire version. `1` = JSON, `2` = CBOR. Any other version → packet rejected. |
| `type` | string | `TEXT`, `LOCATION`, `SOS`, `BROADCAST`, `PAYMENT_INTENT`, `ACK` |
| `packet_id` | string | UUID (32 hex). Identifies the packet; it is the basis of deduplication. |
| `origin` | string | `node_id` of the sender (SHA-256 of the public key, section 3). |
| `origin_pubkey` | string | Sender's Ed25519 public key, in base64. It travels along so any node can verify the signature without a key server. |
| `destination` | string | `node_id` of the recipient, or `"*"` (broadcast — everyone receives). |
| `ttl` | int | Remaining hops (default 5, maximum 5). Each retransmission decreases it by 1. At 0, the packet is discarded. |
| `timestamp` | string | ISO 8601 in UTC, creation time. |
| `payload` | object | Content, according to the type (section 2.1). |
| `signature` | string | Ed25519 signature (base64) over the fields above **except `ttl`, the version and the signature itself**, in canonical form (JSON with sorted keys, no spaces). The version is left out since v0.2 so the same signature verifies in JSON and in CBOR (section 2.2). |

### Why is the TTL left out of the signature?

Each retransmission decreases the TTL. If it were signed, the original
signature would stop being valid at the first hop. TTL is not content — it
is a hop counter — and inflating it gives the attacker no advantage: each
node retransmits the same `packet_id` only once (deduplication, section 4),
and the receiver rejects a TTL above the maximum (5).

### 2.2 CBOR encoding (v0.2) — the compact form

The JSON packet is ~515 bytes with its signature — too big for a
200-byte LoRa frame. The CBOR encoding (``rmp/codec.py``) carries the
same logical packet in ~175 bytes. Measured sizes (signed packets,
Ed25519 signature included):

| Packet | JSON (v1) | CBOR (v2) | Fits LoRa (200 B)? |
|---|---|---|---|
| TEXT `"hi"` (unicast) | 516 B | 176 B | ✅ yes |
| SOS `"help"` (broadcast) | 434 B | 146 B | ✅ yes |
| LOCATION (unicast, no note) | 539 B | 196 B | ✅ yes |
| BROADCAST (official) | 480 B | 158 B | ✅ yes |
| TEXT, 500 characters | 1,014 B | 676 B | ✅ yes — 6 fragments of at most 200 B each (section 6.5) |

How the size is achieved (a CBOR map with integer keys 1–9):

| Key | Content |
|---|---|
| `1` | version (`2`) |
| `2` | type as an int code (TEXT 0, LOCATION 1, SOS 2, BROADCAST 3, PAYMENT_INTENT 4, ACK 5) |
| `3` | packet_id, 16 raw bytes (not 32 hex characters) |
| `4` | origin_pubkey, 32 raw bytes |
| `5` | destination, 32 raw bytes (or `"*"` for broadcast) |
| `6` | ttl |
| `7` | timestamp, int — microseconds since the Unix epoch (integer, not float, so the round-trip is exact) |
| `8` | payload, encoded per type (TEXT: the bare string; encrypted TEXT: `[ephemeral_pubkey, nonce, ciphertext]`; LOCATION/SOS/BROADCAST: small maps with integer keys; anything else: the dict as-is) |
| `9` | signature, 64 raw bytes (or null when unsigned) |

Two things are deliberately NOT in the CBOR map:

* **`origin`** — it is the SHA-256 of `origin_pubkey` (section 3), so
  the decoder recomputes it. That saves 32 bytes and cannot change the
  meaning.
* **The version in the signature** — the signature covers the semantic
  content only (section 2), so the same signature verifies in JSON and
  in CBOR. A relay can therefore transcode a packet between encodings
  without the sender's private key: a packet received as JSON over
  Wi-Fi is forwarded as CBOR over LoRa, and the signature still
  verifies. `Packet.from_bytes` tells the encodings apart by the first
  byte (`{` = JSON, anything else = CBOR).

### 2.1 Message types and `payload`

| Type | `payload` | Use |
|---|---|---|
| `TEXT` | `{"encrypted": false, "text": "..."}` or `{"encrypted": true, "ephemeral_pubkey": b64, "nonce": b64, "ciphertext": b64}` | 1-to-1 message. Without encryption, the text is readable by anyone who retransmits it (signed, but not secret). |
| `LOCATION` | `{"latitude": float, "longitude": float, "note": "..."}` | Location. Latitude/longitude in decimal degrees (WGS84). |
| `SOS` | `{"text": "...", "latitude"?: float, "longitude"?: float}` | Distress call. Always broadcast (`destination: "*"`). |
| `BROADCAST` | `{"text": "...", "category": "...", "official": true}` | Authenticated official announcement (section 9). `category`: `alerta`, `abrigo`, `rota de fuga`, `fim do alerta`. |
| `PAYMENT_INTENT` | `{"intent": {...}}` | Signed payment intent (section 8). |
| `ACK` | `{"packet_id": "..."}` | Delivery confirmation packet (reserved; v0.4 uses link-layer ACK *frames* for fragment retransmission instead — section 6.6 — and this packet type stays reserved for future end-to-end delivery confirmation). |

---

## 3. Identity and addressing

* Each node generates **two keys** offline: **Ed25519** (signing) and
  **X25519** (receiving encrypted messages). There is no registration or
  certificate authority.
* The **`node_id` is the SHA-256 of the Ed25519 public key, in hexadecimal**
  (64 characters). The address IS the identity: whoever has the public key
  computes the address; whoever does not have the private key cannot sign
  as that node.
* The receiver always verifies: `SHA-256(origin_pubkey) == origin`. If it
  does not match, the packet is a forgery and is discarded.
* Keys are saved in a PEM file with permission `0600` (only the owner reads
  it). **Whoever loses the private key loses the identity** — there is no
  "forgot password" in a decentralized system.

Implementation: `rmp/identity.py`, `rmp/crypto.py`.

---

## 4. Routing: controlled flooding

Since there is no server or routing table, v0.1 uses **controlled
flooding**. Each node, upon receiving a packet, does the following, in this
order:

1. **Have I seen this `packet_id` before?** → Discard (duplicate). Each
   node remembers the last 10,000 ids; this prevents infinite storms, even
   in meshes with cycles (A→B→C→A).
2. **Valid TTL?** → `ttl < 0` or `ttl > 5` → discard. `ttl == 0` →
   discard (hops exhausted).
3. **Coherent origin?** → `SHA-256(origin_pubkey) != origin` → discard.
4. **Valid signature?** → No → discard, without replying to the sender
   (no information is given to attackers).
5. **Is it for me (or broadcast)?** → Deliver to the application (inbox).
6. **Is it for another node and is there TTL left?** → Retransmit to all
   neighbors with TTL−1.
7. **Specific destination not reached by anyone?** → Store in
   store-and-forward (section 4.3) to try again later.

TTL is the **maximum number of hops (transmissions)**. With TTL 5, a packet
crosses at most 5 transmissions (e.g. A→B→C→D→E→F).

### 4.1 Honest limits

* Flooding **does not scale** to thousands of nodes: each message is
  retransmitted by almost the entire network. For a local emergency
  (neighborhood, small town, shelter), it is acceptable. Protocols with a
  routing table (BATMAN, OLSR, Babel) are the next step — see ROADMAP.md.
* There is no "best route" choice: there is only "it arrives by some path".
* There is no delivery guarantee for small packets or broadcasts:
  the sender does not know whether they arrived. Fragmented unicast
  packets sent with `send_text_reliable` are the exception: the
  receiver ACKs them and the sender resends the missing fragments
  (section 6.6).

### 4.2 Neighbor discovery

A node learns a neighbor in two ways: when it **receives a packet from
it** (the packet's `origin`, as in v0.1) and — since v0.5 — when it
**receives its signed presence beacon** (section 4.4). Beacons are how
a node finds out who is in direct radio range *before* anyone sends a
message, and how it learns their X25519 keys for automatic encryption.
Transmission itself still needs no prior discovery (flooding), but
encryption to a neighbor now does not need a manual step either.

### 4.3 Store-and-forward

When the destination is not reached (offline, out of range), the node stores
the packet and tries again when the destination reappears — whether because a
neighbor sent something (discovery) or via an explicit attempt
(`node.retry_pending()`).

* Time to live: 24 h (configurable). Capacity: 500 packets; when full, it
  discards the oldest (FIFO).
* Optional persistence in a JSON file (survives restarting the node).
* This is **not** guaranteed delivery: it is "try again later". For
  fragmented unicast packets, `send_text_reliable` adds ACKs and
  retransmission on top (section 6.6) and stores the packet when it
  gives up, so a later retry can still deliver it.

Implementation: `rmp/router.py`, `rmp/store.py`.

### 4.4 Presence beacons and automatic key exchange — v0.5

Before v0.5, two nodes could only exchange messages by hand: there
was no discovery and no automatic key exchange. Beacons close that
gap, with pure protocol work — no hardware needed.

#### The beacon frame

A beacon is a **link-layer frame, not a packet** (like the ACK,
section 6.6): a small signed CBOR map of its own, about 170 bytes with
a short name, so it fits a 200-byte LoRa frame and a 512-byte BLE
frame (`rmp/presence.py`).

| Key | Content |
|---|---|
| `1` | `"RMP-BEACON"` (marker — a packet has the int `2` here, a fragment has `"RMP-FRAG"`, an ACK has `"RMP-ACK"`) |
| `2` | Ed25519 public key, 32 raw bytes (the `node_id` is its SHA-256) |
| `3` | X25519 public key, 32 raw bytes (for receiving encrypted messages) |
| `4` | counter, strictly increasing per node (starts at 1) |
| `5` | timestamp, wall-clock microseconds since the Unix epoch |
| `6` | readable name (display only, at most 32 characters — longer names are truncated) |
| `7` | Ed25519 signature (64 bytes) over keys 1–6, as canonical CBOR |

#### Rules

* **One hop only.** A beacon is broadcast on all simulated radio
  transports and heard by nodes in direct range. A node **never
  retransmits** a beacon it received: relaying one would lie about
  who is nearby, and the neighbor table would fill with nodes that
  are hops away. Beacons are not sent over TCP (TCP peers are not
  radio neighbors).
* **Periodic.** Default every 30 s (`Node.start_beaconing()` sends
  them in the background; `Node.send_beacon()` sends one now).
* **Signed.** A beacon whose signature does not verify, or whose
  `node_id` does not match its signing key, is discarded.
* **Replay-proof by counter.** A beacon is accepted only when its
  counter is strictly larger than the last accepted counter from
  that node. Replaying an old beacon — or the newest one twice —
  is rejected. A beacon dated more than 5 minutes in the future is
  also rejected (clock-skew guard).
* **Expiry by silence.** A neighbor stays listed while its beacons
  keep arriving; after 3 missed intervals (default 90 s) of silence
  it is removed — and its learned X25519 key is removed with it, so
  automatic encryption stops for a node that is gone. Expiry uses a
  monotonic clock, so a wall-clock jump cannot expire (or revive)
  neighbors. Expired entries are pruned when a beacon arrives or is
  sent, or explicitly with `Node.prune_neighbors()`.
* **Rate limiting, before verification.** A frame arriving less than
  0.5 s after the previous frame from the same node is dropped
  WITHOUT verifying its signature — verification is the expensive
  part, and a flood of beacons must not keep a node busy verifying
  forever. That bounds the work per sender; it does not stop a
  Sybil flood (many fake identities) — nothing in v0.5 does.
* **Bounded table.** At most 256 neighbors; when full, new nodes are
  ignored (existing neighbors are never evicted for a stranger).

#### Automatic E2EE

When a beacon is accepted, the node records the sender's X25519 key
(`Node.known_encryption_key()`). From then on, `send_text` and
`send_text_reliable` encrypt automatically when no explicit key is
given: the first message to a newly discovered neighbor is already
encrypted, with no manual step. An explicit out-of-band key (v0.1)
still works and always wins. When no key is known at all, the message
travels readable (signed, but not confidential) — exactly the v0.1
behavior. A beacon also wakes delivery: a newly discovered neighbor
triggers a retry of the packets stored for it.

#### What a beacon does NOT prove

* **It does not prove the node is physically near.** It proves that
  *someone* transmitted a beacon signed by that key, and that this
  node heard it — directly or through a relay that re-broadcast it.
  A malicious node can re-broadcast another node's beacon and make
  distant nodes believe the victim is nearby. Presence is a hint
  about radio reachability, not a location proof.
* **It does not prove the name.** The readable name is self-declared
  and unsigned in any trust sense (it is inside the signature, so it
  cannot be altered in transit — but anyone can name themselves
  anything, including "Civil Defense"). Never display a beacon name
  as an authenticated identity.
* **It does not stop Sybil attacks.** Generating a new identity is
  free, so an attacker can announce many fake neighbors and fill the
  table (bounded at 256) or confuse the user interface. The table
  bound limits the damage; it does not prevent it.
* **The counter restarts at 1 when the node restarts.** A neighbor
  that still holds the old entry rejects the restarted node's
  beacons until that entry expires — at most one expiry period
  (90 s) later. Persisting the counter across restarts is future
  work.

Implementation: `rmp/presence.py`, `rmp/node.py` (beacon handling and
automatic encryption).

---

## 5. Cryptography

Library: **`cryptography`** (Python). It is a mandatory dependency — there
is no "no cryptography" mode, because an emergency protocol without
signatures would allow forging an SOS or an official announcement.

### 5.1 Signing — Ed25519

* Every message is signed with the sender's Ed25519 key.
* The signature covers all packet fields except `ttl` and itself
  (see section 2).
* Verification: any node, using the public key that travels in the packet.

### 5.2 End-to-end encryption (E2EE) — X25519 + HKDF + ChaCha20-Poly1305

* The sender generates a **new ephemeral key per message**, combines it with
  the recipient's X25519 public key (Diffie-Hellman), derives the cipher key
  with HKDF-SHA256 (label `rmp-v1-e2ee`), and encrypts with
  ChaCha20-Poly1305 (which authenticates: any alteration is detected).
* Only the recipient decrypts. An intermediary node that retransmits does
  not read the content — but **knows a message exists, who sent it, and to
  whom** (metadata is not encrypted in v0.1; see SECURITY.md).
* The envelope travels in the TEXT packet's `payload` (`encrypted: true`).

### 5.3 Key distribution — automatic for direct neighbors (v0.5)

**There is no PKI.** To send encrypted, the sender needs the
recipient's X25519 public key — and since v0.5 it usually gets it
from the recipient's signed presence beacon (section 4.4): a node
that discovers a neighbor automatically learns its key, and the
first message to it is already encrypted. The manual out-of-band
exchange (QR code, prior contact, etc.) still works and is still
needed for **distant nodes**: beacons travel one hop only, so a node
three hops away never announces its key to you. Unencrypted messages
keep working normally — signed, but readable by whoever retransmits
them.

---

## 6. Transports

A transport is "the radio" over which packets travel. RMP defines a
single abstraction (`TransportProfile`: range, latency, loss, maximum
size) and four implementations:

| Transport | Status | Range | Latency | Loss | Max packet |
|---|---|---|---|---|---|
| `loopback-tcp` | ✅ **REAL** (TCP localhost) | — | ~0 | 0 | 1 MB |
| `wifi-direct` | 🟡 **SIMULATED** | 100 m | 10–50 ms | 1% | 1 MB |
| `ble` | 🟡 **SIMULATED** | 30 m | 50–300 ms | 5% | 512 B |
| `lora` | 🟡 **SIMULATED** (CBOR since v0.2) | 3 km | 0.5–2 s | 10% | 200 B |

### 6.1 LoopbackTCP (real)

A real TCP server on `127.0.0.1:port`. Each message is a frame
(4 bytes of size + JSON). Two nodes in different terminals really talk —
see `python -m rmp.cli node`. It is the only real transport in v0.2 and
serves to validate the protocol outside the simulation.

### 6.2 Simulated medium (`SimulatedMedium`)

The "world" of tests and the demo: nodes with position (x, y), range per
transport, random latency and loss (fixed seed = reproducible),
online/offline nodes. Each delivery (or loss) is recorded, so the demo
can reconstruct the path taken. Nothing here uses a real radio — and
nothing here pretends to.

### 6.3 LoRa and packet size — fixed for short messages in v0.2

**What v0.1 found (still true for JSON):** an RMP packet in JSON with
an Ed25519 signature is **~515 bytes** — it does not fit in a 200-byte
LoRa frame, even with short text. Raw JSON bytes sent over simulated
LoRa are still rejected (the test
`test_lora_pacote_json_nao_cabe_na_v01` proves it).

**What v0.2 fixed:** the CBOR encoding (section 2.2) shrinks the same
packet to **~175 bytes**, so short TEXT, SOS, LOCATION and BROADCAST
packets now travel over (simulated) LoRa. Nodes send CBOR on LoRa and
keep JSON on the other transports; `Packet.from_bytes` accepts both.
The tests `test_lora_cbor_cabe_na_v02` and `test_lora_cbor_sos_chega`
prove the delivery.

**What is still not fixed:** a single *frame* is still 200 bytes —
fragmentation works around that, it does not change it. Lost fragments
are now retransmitted (section 6.6), so a long message over lossy LoRa
usually arrives — but "usually" is not "always": after 3 attempts the
sender gives up. Nothing here uses a real LoRa radio yet — the
transport is simulated.

### 6.4 Note on TCP and store-and-forward

TCP does not allow mapping an address to a `node_id` with certainty (an
incoming connection uses an ephemeral port). Therefore, in v0.1, a node
considers a destination "reached via TCP" if it successfully sent to at
least one TCP peer **and** has already received something from that
destination via TCP before. It is an honest heuristic, documented in the
code (`rmp/node.py`).

Implementation: `rmp/transports.py`.

### 6.5 Fragmentation and reassembly — long packets over LoRa

A CBOR packet larger than a LoRa frame is split into **fragments**
(`rmp/fragment.py`). Each fragment is a CBOR map of its own that fits
the frame, and the receiver rebuilds the original packet before the
router sees it.

| Key | Content |
|---|---|
| `1` | `"RMP-FRAG"` (marker — a packet has the int `2` here, so a fragment can never be mistaken for a packet) |
| `2` | `packet_id` of the original packet, 16 raw bytes |
| `3` | fragment index (0-based) |
| `4` | total number of fragments |
| `5` | the chunk of the original encoded packet, raw bytes (at most 118) |
| `6` | CRC32 of the chunk |
| `7` | destination `node_id`, 32 raw bytes — present for unicast packets
(v0.4, so the destination can ACK a partial reassembly), omitted for
broadcasts |

Rules:

* **Split on send, join on receive.** `Node._transmit` fragments a
  CBOR packet that does not fit the LoRa frame; `Node.receive`
  reassembles before calling the router. Small packets and JSON on
  other transports take the existing path, unfragmented.
* **Order does not matter, duplicates are harmless.** Fragments are
  stored by index; a duplicate is ignored.
* **Corruption is caught twice.** A fragment whose CRC32 does not
  match its chunk is discarded. And the Ed25519 signature is verified
  on the *reassembled whole packet* — never on a fragment — so even a
  corruption the CRC missed cannot forge a message: the signature
  would fail and the router would discard the packet.
* **TTL counts hops, not fragments.** A relay reassembles, then
  routes the packet once, decreasing the TTL by 1 — not once per
  fragment.
* **Incomplete reassemblies expire.** After 60 seconds without
  completion, the partial reassembly is discarded and its memory freed.
* **DoS limits.** At most 16 simultaneous incomplete reassemblies,
  at most 1,000,000 bytes held in total, at most 128 fragments per
  packet (128 × 118 bytes = 15,104 bytes of encoded packet — about
  **14,900 characters of text**, measured: a 14,928-character text
  crosses simulated LoRa; a 5,000-character text is 5,176 bytes as
  CBOR, 44 fragments). When the reassembler is full, fragments of a
  new packet are ignored — existing reassemblies are never dropped to
  make room for a stranger.
* **Retransmission (v0.4, section 6.6).** A lost fragment no longer
  means a lost message for unicast packets sent with
  `send_text_reliable`: the destination ACKs the fragments it holds
  and the sender resends only the missing ones. Before v0.4, a long
  message over *lossy* LoRa (the real profile loses ~10% of frames)
  often did not arrive: with 6 fragments, the chance of losing at
  least one is ~47%. Measured over 10 seeds at 10% loss, best-effort
  delivery of a 500-character text was 6/10; with retransmission it
  was 10/10. Fragmentation makes long messages *possible* on LoRa;
  retransmission makes them *likely* — not guaranteed: after 3
  attempts the sender gives up (and stores the packet for later).

---

## 6.6 ACK and retransmission of lost fragments — v0.4

When a node sends a fragmented unicast packet reliably
(`Node.send_text_reliable`, `Node.send_reliable`), the receiver
answers with **ACK frames** and the sender resends only the missing
fragments (`rmp/ack.py`).

### The ACK frame

An ACK is a **link-layer frame, not a packet**: a signed packet is
~175 bytes before any payload, so a signed ACK carrying a bitmap
would not fit a 200-byte LoRa frame. The ACK is a tiny unsigned CBOR
map — 51 bytes even for the maximum 128 fragments:

| Key | Content |
|---|---|
| `1` | `"RMP-ACK"` (marker — a packet has the int `2` here, a fragment has `"RMP-FRAG"`) |
| `2` | `packet_id` of the original packet, 16 raw bytes |
| `3` | total number of fragments |
| `4` | bitmap of received fragments, raw bytes (bit `i` set = fragment `i` held; 128 fragments need 16 bytes) |
| `5` | TTL (remaining hops, decreased on each forward, maximum 5) |

### Why a bitmap, and why unsigned

* **Bitmap, not cumulative ACK.** A cumulative ACK ("I have everything
  up to fragment N") forces resending fragments the receiver already
  has whenever a middle fragment is lost. A bitmap says exactly which
  fragments arrived, so the sender resends only the missing ones.
* **Unsigned, deliberately.** An ACK is a *hint* about what arrived,
  not a statement the network trusts. A forged ACK can only make the
  sender stop retransmitting early — exactly the same damage as a
  malicious node silently dropping fragments, which the protocol
  already does not defend against (section 10). The *message itself*
  stays signed end to end: a forged ACK can never forge, alter, or
  deliver a message, and a forged fragment can never pass the CRC
  plus the packet signature. Authenticating ACKs needs a lightweight
  per-link key and is future work (see ROADMAP.md).

### How it flows

1. **The destination ACKs what it holds.** After each fragment of a
   unicast packet it holds a partial reassembly for, the destination
   sends an ACK with the current bitmap — but only when the bitmap
   changed, so a duplicate fragment does not trigger a repeat ACK.
   When the reassembly completes, it sends a full ACK (all bits set).
2. **A lost ACK is harmless.** The sender resends the fragments its
   last ACK did not confirm (or all of them, when no ACK arrived at
   all). A duplicate fragment at the destination is answered with a
   full ACK — the destination remembers completed fragmented packets
   for this — and the router's deduplication discards the reassembled
   duplicate, so the message is delivered exactly once.
3. **ACKs are flooded.** There is no routing table, so an ACK is
   broadcast and every node forwards each *distinct* ACK once
   (deduplicated by `packet_id` + bitmap, bounded by TTL 5). The
   sender is the final recipient: a node never forwards an ACK for a
   packet it originated. That is also how ACKs cross multi-hop paths
   (A → B → C): the ACK floods back through B to A.
4. **The sender gives up cleanly.** Up to 3 attempts (first try +
   2 resends), with exponential backoff between rounds (0.2 s,
   doubled each round; deployments over real LoRa hops should raise
   it — one hop takes 0.5–2 s). After the last attempt the sender
   returns a `DeliveryResult` saying which fragments are still
   missing, and stores the packet in store-and-forward so a later
   `retry_pending()` can try again. Giving up is a *result*, not a
   silent failure.
5. **Scope.** Only fragmented *unicast* packets are retransmitted,
   and only when sent with `send_text_reliable` / `send_reliable`.
   Broadcasts have no single receiver to ACK them, and short packets
   that fit in one frame take the existing best-effort path unchanged
   (`send_text` behaves exactly as before). Retransmission is
   end-to-end: when the sender resends a fragment, each relay on the
   path reassembles and re-forwards the whole packet again — the
   relay does not resend only the missing fragment. Per-hop selective
   retransmission is future work.

### Measured delivery (10% frame loss, 500-character text, 10 seeds)

| | Delivered |
|---|---|
| Best-effort (v0.3, no retransmission) | 6/10 |
| Reliable (v0.4, ACK + retransmission, up to 4 attempts) | 10/10 |

Without loss, a reliable send takes 1 attempt and sends exactly the
fragment count (6 for a 500-character text). With one fragment lost,
it takes 2 attempts and sends 7 fragments (6 + only the lost one) —
never a full resend while a partial ACK arrived.


---

## 7. Node

The node (`rmp/node.py`) brings together identity, router, storage, and
transports. Main API:

```python
node.send_text(destino, "oi")                 # text (optional: encrypt_to=key)
node.send_text_reliable(destino, "oi")        # text with ACK + retransmission over LoRa (v0.4)
node.send_location(destino, -16.68, -49.25)   # location
node.send_sos("socorro", -16.68, -49.25)      # SOS broadcast
node.decrypt_text(pacote)                     # decrypts encrypted TEXT
node.retry_pending()                          # retries the stored packets
node.send_beacon()                            # signed presence beacon (v0.5)
node.start_beaconing() / node.stop_beaconing()  # periodic beacons (v0.5)
node.prune_neighbors()                        # drop neighbors silent too long (v0.5)
node.known_encryption_key(node_id)            # X25519 key learned from a beacon (v0.5)
node.start_tcp(porta) / node.add_tcp_peer(host, porta)
node.inbox                                    # delivered messages
node.neighbors                                # known neighbors
node.presence                                 # neighbor table with last-seen time (v0.5)
```

---

## 8. Offline payments — signed intent, NOT settlement

**Read carefully.** RMP v0.1 offers a **signed payment intent**: "I, the payer, commit to paying X to the payee, with this unique identifier, valid until this date". The intent travels through the mesh, enters a queue (`PaymentQueue`, persisted in JSON) and, when some node regains internet, an **external system** reads the queue and tries to settle each intent.

What v0.1 does **NOT** do — and no honest protocol promises offline:

* **Does not prevent offline double-spending.** Without a central registry
  or consensus, nothing prevents promising the same money twice while
  offline. The protection is different: the signature proves **who**
  promised and **what**, so fraud leaves cryptographic proof and can be
  collected on later.
* **Does not verify balance.** Only the online settlement system verifies.
* **Does not move money.** Storing in the queue moves nothing.

Intent rules: value in **cents (integer)**, currency as a code
(`BRL`, `USD`...), unique `intent_id` (avoids settling twice), validity
(default 7 days). The queue rejects an intent with an invalid signature,
expired, or duplicated. Any document saying RMP "validates offline
transactions" is wrong — see SECURITY.md.

Implementation: `rmp/payment.py`.

---

## 9. Authenticated official channel (broadcast)

Official announcements (Civil Defense, city hall) use their own Ed25519
key, separate from node keys. Each node keeps a list of official keys it
trusts (configured out of band, e.g. when installing the app). The node only
delivers/displays the announcement if:

1. it is a `BROADCAST` marked `official`;
2. the packet signature is valid;
3. the origin key is on the trust list.

A forged or tampered announcement is discarded — and the tests prove it.
This protects **authenticity** ("it really was the Civil Defense"), not
availability (an attacker may try to drown out the announcement by flooding
the network — see SECURITY.md).

Implementation: `rmp/broadcast.py`.

---

## 10. What v0.1 does NOT protect against / does NOT do

Honest list — each item is a real limitation, not a detail:

1. **No anonymity against a global observer.** Origin, destination, and
   time travel in the clear. Anyone observing the network knows who talks
   to whom.
2. **No protection against a malicious node that drops packets.** An
   intermediary can silently swallow messages; flooding mitigates it
   (there are other paths), but does not solve it.
3. **No defense against flooding (DoS).** An attacker can generate valid
   packets en masse and congest the mesh. There is no rate limiting or
   proof of work in v0.1 for packets — beacons alone are rate-limited
   since v0.5 (section 4.4), and the neighbor table is bounded, but a
   flood of packets or of fake beacon identities (Sybil) is still
   not stopped.
4. **No delivery guarantee for small packets and broadcasts.** Without
   mandatory ACK, the sender does not know if they arrived.
   Fragmented unicast packets sent with `send_text_reliable` are the
   exception (section 6.6) — and even those give up after 3 attempts.
5. **No offline payment validation** (section 8).
6. **LoRa carries CBOR packets, not JSON ones** (section 6.3). JSON
   packets (~515 bytes) still do not fit a 200-byte LoRa frame, and
   long texts cross it only as fragments (section 6.5, up to ~14,900
   characters) — retransmitted when lost (section 6.6), so a long
   message over lossy LoRa usually arrives, but not always.
7. **No real BLE/Wi-Fi Direct.** Real radios only exist in v0.6
   (Android). v0.5 proves the protocol, not the radio.
8. **Keys without rotation or revocation.** If an official key leaks,
   revocation is manual (update the trust list).
9. **Clocks not synchronized.** The `timestamp` is informational; there is
   no strong protection against replay of old packets (deduplication
   covers recent replays — 10,000 ids). Beacons add a counter and a
   future-timestamp guard (section 4.4), but a node whose clock is
   wrong can still have its beacons rejected, and a replayed beacon
   with a fresh counter is only possible with the private key.
10. **No metadata privacy** (section 5.2).
11. **Beacons do not prove proximity or identity** (section 4.4): a
    beacon can be re-broadcast by a third node, the readable name is
    self-declared, and fake identities are free (Sybil). A beacon
    proves a key signed a message, nothing more.
12. **No key exchange with distant nodes.** Beacons travel one hop
    only: automatic E2EE works for direct neighbors; a node three
    hops away still needs its key exchanged out of band (section 5.3).

See also `SECURITY.md` (full threat model).

---

## 11. How to run

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q        # 130 tests
.venv/bin/python scripts/demo_mesh.py  # demo A -> B -> C + SOS + store-and-forward + LoRa fragmentation + reliable delivery + presence beacons and automatic E2EE
.venv/bin/python -m rmp.cli demo
```

Two real nodes over TCP (two terminals):

```bash
# terminal 1
.venv/bin/python -m rmp.cli keygen --out ana.pem --name Ana
.venv/bin/python -m rmp.cli node --identity ana.pem --port 9001 --peer 127.0.0.1:9002
# terminal 2
.venv/bin/python -m rmp.cli keygen --out bia.pem --name Bia
.venv/bin/python -m rmp.cli node --identity bia.pem --port 9002 --peer 127.0.0.1:9001
```

---

## 12. Code structure

```
rmp/
  packet.py      packet format, signing, serialization (JSON + CBOR)
  codec.py       compact CBOR encoding (v0.2) — LoRa-sized packets
  fragment.py    fragmentation with reassembly (v0.3) — long packets over LoRa
  ack.py         bitmap ACK and retransmission of lost fragments (v0.4)
  crypto.py      Ed25519, X25519 + ChaCha20-Poly1305
  identity.py    node keys, node_id, PEM persistence
  router.py      controlled flooding, dedup, TTL
  store.py       store-and-forward (persistent queue)
  node.py        the node: brings it all together, application API
  transports.py  profiles, simulated medium, real TCP
  payment.py     signed payment intent + queue
  broadcast.py   authenticated official channel
  presence.py    signed presence beacons + neighbor table + automatic E2EE (v0.5)
  cli.py         command line (keygen, demo, node)
scripts/demo_mesh.py   mesh demonstration (3 scenarios)
tests/                 130 pytest tests
docs/SPEC.md           this document
```

---

## 13. Changelog

### v0.5 (Dec/2026)

* **Signed presence beacons** (`rmp/presence.py`, section 4.4): each
  node announces itself periodically (default every 30 s) with a
  signed CBOR frame (~170 bytes, fits LoRa) carrying its Ed25519
  public key, its X25519 public key, a readable name, a strictly
  increasing counter and a timestamp. Neighbors discover each other
  without manual setup; beacons are one hop only (never relayed), so
  presence means direct radio range. Forged beacons fail the
  signature, replays fail the counter, beacons from the far future
  fail the clock-skew guard, and frames arriving faster than 0.5 s
  from the same node are dropped before verification (rate limiting).
  Neighbors expire after 3 missed intervals (90 s) of silence, and
  the learned key expires with them.
* **Automatic E2EE** (section 5.3): a beacon's X25519 key is recorded
  on discovery, and `send_text` / `send_text_reliable` encrypt
  automatically when no explicit key is given — the first message to
  a newly discovered neighbor is already encrypted. The manual
  out-of-band key still works and always wins; with no key known,
  messages stay readable (v0.1 behavior). Keys for distant nodes
  still need out-of-band exchange (beacons are one hop only).
* New API: `Node.send_beacon`, `Node.start_beaconing` /
  `Node.stop_beaconing`, `Node.prune_neighbors`,
  `Node.known_encryption_key`, `Node.presence`. Demo scenario 6
  proves discovery (B finds A and C, A never finds C) and automatic
  encryption (A → B encrypted, B reads it). 130 tests (24 new).

### v0.4 (Dec/2026)

* **ACK and retransmission of lost fragments** (`rmp/ack.py`,
  section 6.6): the destination ACKs the fragments it holds with a
  bitmap ACK (a tiny unsigned link-layer frame — 51 bytes even for
  128 fragments), and the sender resends only the missing ones, up
  to 3 attempts with exponential backoff, then gives up with a clear
  `DeliveryResult` and stores the packet for a later retry. A lost
  ACK is harmless (the sender resends; the destination answers
  duplicates with a full ACK). ACKs are flooded like everything
  else, so they cross multi-hop paths. New API:
  `Node.send_text_reliable` / `Node.send_reliable`. Measured at 10%
  frame loss, 500-character text, 10 seeds: best-effort 6/10,
  reliable 10/10.
* **Fragment format change (accepted):** fragments now carry the
  destination `node_id` (key 7, 32 raw bytes) so the destination can
  ACK a partial reassembly. The header grew, so the payload per
  fragment shrank from 150 to 118 bytes: a 500-character text now
  takes 6 fragments instead of 5, a 5,000-character text 44 instead
  of 35, and the largest text that crosses is 14,928 characters
  instead of 19,024. Fragments without a destination (broadcasts,
  and fragments created by direct `fragment_bytes` calls) keep the
  v0.3 behavior: reassembled, never ACKed.

### v0.3 (Dec/2026)

* **Fragmentation with reassembly** (`rmp/fragment.py`, section
  6.5): a CBOR packet larger than a 200-byte LoRa frame is split into
  fragments of at most 200 bytes (150 bytes of payload + header with
  packet_id, index, total and CRC32) and reassembled by the receiver
  before routing. Out-of-order fragments reassemble, duplicates are
  ignored, corrupt fragments are discarded by CRC, incomplete
  reassemblies expire after 60 s, and simultaneous reassemblies and
  total bytes are capped (DoS protection). The signature is verified
  on the reassembled whole packet, never on fragments. Measured: a
  500-character text (676 bytes as CBOR) crosses simulated LoRa in 5
  fragments; the largest text that crosses is 19,024 characters
  (128 fragments). No retransmission of lost fragments yet — a long
  message over lossy LoRa may not arrive.

### v0.2 (Dec/2026)

* **CBOR encoding** (`rmp/codec.py`, section 2.2): the same packet in
  ~175 bytes instead of ~515, so short messages fit a 200-byte LoRa
  frame. Nodes send CBOR over LoRa and JSON elsewhere;
  `Packet.from_bytes` accepts both.
* **Encoding-independent signature:** the protocol version left the
  signed fields, so one signature verifies in JSON and in CBOR, and a
  relay can transcode without the sender's private key.
* **Compatibility break (accepted):** packets signed by v0.1 do NOT
  verify under v0.2, because v0.1 signed the version field and v0.2
  does not. v0.1 was a local proof of concept, never deployed, so no
  real network is affected.
* Dependency added: `cbor2>=6` (see `requirements.txt`).

### v0.1 (Dec/2026)

* First working proof of concept: signed JSON packets, controlled
  flooding, store-and-forward, E2EE, simulated transports + real TCP,
  SOS, official channel, signed payment intent. 61 tests.
