package br.dev.scorpioncode.rmp

// ---------------------------------------------------------------------------
// RMP node: a participant in the mesh network (SPEC, section 7).
//
// The node brings all the pieces together: Identity (who I am),
// Router (what to do with each packet that arrives), PacketStore
// (packets kept for delivery later), and transports (where packets go
// out — real radios behind `RmpTransport`, never the simulated medium
// of the Python reference).
//
// Transport mapping (the Python node chose the encoding by profile
// name; here only `maxPayloadBytes` is visible, so the rule is by
// size): a transport with `maxPayloadBytes <= 200` is LoRa-like —
// packets go as CBOR and are fragmented when they still do not fit.
// Any larger transport carries the JSON encoding. A frame that does
// not fit a transport is skipped for that transport, never cut.
//
// `RmpTransport.broadcast` reports only "handed to the radio", not
// who received the frame, so "reached" (used by store-and-forward)
// is approximated as the known direct neighbors when at least one
// transport accepted the frame: a broadcast goes to every peer in
// range, and the neighbor set is what this node knows is in range.
//
// Threading: one lock guards the node's mutable state. `receive` runs
// under it (re-entrant: a relayed packet can come back to this node
// on the same thread through a synchronous transport). The reliable
// sender never holds the lock while waiting for ACKs, so ACKs can
// arrive mid-send.
// ---------------------------------------------------------------------------

/** How many completed fragmented packets a node remembers (to answer a late duplicate fragment with a full ACK). */
const val MAX_COMPLETED_FRAGMENTS = 256

class MeshNode(
    val identity: Identity,
    val transports: List<RmpTransport> = emptyList(),
    val onMessage: ((RmpPacket) -> Unit)? = null,
    val presence: NeighborTable = NeighborTable(),
    store: PacketStore? = null,
) {
    val nodeId: String get() = identity.nodeId
    val shortId: String get() = identity.shortId

    /** Messages delivered to this node. */
    val inbox = mutableListOf<RmpPacket>()

    /** Nodes we have heard something from (kept in sync with [presence]). */
    val neighbors = mutableSetOf<String>()

    val store: PacketStore = store ?: PacketStore()

    private val lock = Any()

    // X25519 public keys learned from beacons, by node_id: the
    // automatic E2EE key exchange (v0.5). A key is removed when its
    // neighbor expires (see pruneNeighbors).
    private val contactKeys = HashMap<String, ByteArray>()

    // Counter of the beacons this node sent (starts at 1, strictly
    // increasing; restarts at 1 if the node restarts).
    private var beaconCounter = 0
    @Volatile
    private var beaconStop = false
    private var beaconThread: Thread? = null

    // Fragments of large packets arriving over LoRa are reassembled
    // here, before the router sees anything.
    private val reassembler = FragmentReassembler()

    // ACKs for fragmented packets this node sent reliably: which
    // fragments the receiver confirmed.
    private val ackTracker = AckTracker()

    // ACK frames already seen, as (packet_id, bitmap hex) — a node
    // forwards each distinct ACK once (flood deduplication).
    private val seenAcks = LinkedHashMap<Pair<String, String>, Unit>()

    // Fragmented packets already completed and delivered, as
    // packet_id -> total fragments. A late duplicate fragment (the
    // sender never saw our "complete" ACK) gets a full ACK back
    // instead of starting a new reassembly.
    private val completedFragments = LinkedHashMap<String, Int>()

    // Last bitmap ACKed per packet, so a duplicate fragment does not
    // trigger a repeat ACK with the same information.
    private val lastAckSent = HashMap<String, Set<Int>>()

    val router = Router(
        nodeId = nodeId,
        deliverFn = ::deliver,
        transmitFn = ::transmit,
        store = this.store,
    )

    init {
        // Wire every transport's onReceive to receive(): a frame that
        // arrives on any radio is handed to this node.
        for (transport in transports) {
            transport.start { raw -> receive(raw) }
        }
    }

    /** Stop beaconing and stop every transport. Safe to call twice. */
    fun stop() {
        stopBeaconing()
        for (transport in transports) {
            try {
                transport.stop()
            } catch (e: Exception) {
                // A failing transport must not stop the others.
            }
        }
    }

    // -- sending (application) ------------------------------------------------

    private fun createPacket(type: PacketType, destination: String, payload: Map<String, JsonValue>): RmpPacket {
        val packet = RmpPacket(
            type = type,
            origin = nodeId,
            originPubkey = identity.publicKeyBytes,
            destination = destination,
            payload = payload,
        )
        return packet.sign { identity.sign(it) }
    }

    private fun send(packet: RmpPacket): Set<String> {
        router.markSeen(packet.packetId)
        return transmit(packet)
    }

    private fun textPayload(text: String, encryptTo: ByteArray?): Map<String, JsonValue> {
        if (encryptTo != null) {
            val envelope = Crypto.encryptFor(encryptTo, text.toByteArray(Charsets.UTF_8))
            return linkedMapOf<String, JsonValue>(
                "encrypted" to true,
                "ephemeral_pubkey" to envelope.ephemeralPubkey.toBase64(),
                "nonce" to envelope.nonce.toBase64(),
                "ciphertext" to envelope.ciphertext.toBase64(),
            )
        }
        return linkedMapOf("encrypted" to false, "text" to text)
    }

    /**
     * The X25519 key to encrypt a message to `destination` with. An
     * explicit key (out-of-band exchange, v0.1) always wins. When none
     * is given, the key learned from the destination's beacon is used
     * (automatic E2EE, v0.5). Returns null when no key is known: the
     * message then travels readable (signed, but not confidential).
     */
    private fun encryptionKeyFor(destination: String, encryptTo: ByteArray?): ByteArray? =
        encryptTo ?: synchronized(lock) { contactKeys[destination] }

    /**
     * Send a text message to a node (best-effort: no ACK, no
     * retransmission — see [sendTextReliable] for the reliable variant).
     * Encrypts automatically when the destination's key was learned
     * from its beacon and no explicit key is given.
     */
    fun sendText(destination: String, text: String, encryptTo: ByteArray? = null): RmpPacket {
        val payload = textPayload(text, encryptionKeyFor(destination, encryptTo))
        val packet = createPacket(PacketType.TEXT, destination, payload)
        send(packet)
        return packet
    }

    /**
     * Send a text message with ACK and retransmission (v0.4, SPEC
     * section 6.6). Returns `(packet, result)`. Only fragmented
     * unicast packets over a LoRa-like transport take the reliable
     * path; anything else is sent best-effort exactly like [sendText],
     * and the result says so.
     */
    fun sendTextReliable(
        destination: String,
        text: String,
        encryptTo: ByteArray? = null,
        maxAttempts: Int = DEFAULT_MAX_ATTEMPTS,
        ackWaitS: Double = DEFAULT_ACK_WAIT_S,
    ): Pair<RmpPacket, DeliveryResult> {
        val payload = textPayload(text, encryptionKeyFor(destination, encryptTo))
        val packet = createPacket(PacketType.TEXT, destination, payload)
        return packet to sendReliable(packet, maxAttempts = maxAttempts, ackWaitS = ackWaitS)
    }

    /**
     * Reliably send an already built (signed) packet. The tracker
     * entry is created *before* the first transmission: ACKs can
     * arrive while the sender is still transmitting.
     */
    fun sendReliable(
        packet: RmpPacket,
        maxAttempts: Int = DEFAULT_MAX_ATTEMPTS,
        ackWaitS: Double = DEFAULT_ACK_WAIT_S,
    ): DeliveryResult {
        val lora = transports.firstOrNull { it.maxPayloadBytes <= MAX_FRAGMENT_BYTES }
        if (lora == null) {
            send(packet)
            return DeliveryResult(
                packet.packetId, false, 0, 0,
                note = "no LoRa transport: sent best-effort, delivery unknown",
            )
        }
        val cbor = packet.toCbor()
        if (!needsFragmentation(cbor, lora.maxPayloadBytes)) {
            send(packet)
            return DeliveryResult(
                packet.packetId, false, 0, 0,
                note = "packet fits one LoRa frame: sent best-effort, delivery unknown",
            )
        }
        val fragments = fragmentBytes(cbor, packet.packetId, lora.maxPayloadBytes, destination = packet.destination)
        val total = fragments.size
        router.markSeen(packet.packetId)
        ackTracker.expect(packet.packetId, total)
        var fragmentsSent = 0
        var attemptsUsed = 0
        try {
            for (attempt in 1..maxAttempts) {
                attemptsUsed = attempt
                val missing = ackTracker.missing(packet.packetId)
                if (missing.isEmpty()) break
                transmitFragments(lora, fragments, missing)
                fragmentsSent += missing.size
                if (ackTracker.isComplete(packet.packetId)) break
                // Wait for ACKs before the next round. No pause after
                // the last attempt: there is no next round.
                if (attempt < maxAttempts) {
                    Thread.sleep((ackWaitS * 1000 * (1 shl (attempt - 1))).toLong())
                }
            }
            if (ackTracker.isComplete(packet.packetId)) {
                return DeliveryResult(packet.packetId, true, attemptsUsed, fragmentsSent)
            }
            val missing = ackTracker.missing(packet.packetId)
            // Give up: keep the packet in store-and-forward so a later
            // retryPending() can try again when the destination
            // reappears, instead of dropping it silently.
            val stored = store.add(packet)
            return DeliveryResult(
                packet.packetId, false, attemptsUsed, fragmentsSent,
                missing = missing, stored = stored,
                note = "gave up after $maxAttempts attempts; ${missing.size} of $total fragments unconfirmed",
            )
        } finally {
            ackTracker.forget(packet.packetId)
        }
    }

    /** Transmit only the selected fragments on one transport. */
    private fun transmitFragments(transport: RmpTransport, fragments: List<ByteArray>, indices: List<Int>) {
        for (index in indices) {
            transport.broadcast(fragments[index])
        }
    }

    /** Send a location (latitude/longitude) to a node. */
    fun sendLocation(destination: String, latitude: Double, longitude: Double, note: String = ""): RmpPacket {
        val packet = createPacket(
            PacketType.LOCATION,
            destination,
            linkedMapOf<String, JsonValue>("latitude" to latitude, "longitude" to longitude, "note" to note),
        )
        send(packet)
        return packet
    }

    /** Send an SOS as broadcast: every node receives and relays it. */
    fun sendSos(message: String, latitude: Double? = null, longitude: Double? = null): RmpPacket {
        val payload = LinkedHashMap<String, JsonValue>()
        payload["text"] = message
        if (latitude != null && longitude != null) {
            payload["latitude"] = latitude
            payload["longitude"] = longitude
        }
        val packet = createPacket(PacketType.SOS, BROADCAST_DESTINATION, payload)
        send(packet)
        return packet
    }

    /** Decrypt the text of an encrypted TEXT packet, addressed to this node. */
    fun decryptText(packet: RmpPacket): String {
        val payload = packet.payload
        if (payload["encrypted"] != true) return payload["text"] as? String ?: ""
        val envelope = Envelope(
            ephemeralPubkey = (payload["ephemeral_pubkey"] as String).base64ToBytes(),
            nonce = (payload["nonce"] as String).base64ToBytes(),
            ciphertext = (payload["ciphertext"] as String).base64ToBytes(),
        )
        return Crypto.decryptWith(identity.encryptionKeyPair.private, envelope).toString(Charsets.UTF_8)
    }

    // -- receiving -------------------------------------------------------

    /**
     * Receive raw bytes from a transport and hand them to the router.
     * Returns the router's decision ("delivered", "relayed",
     * "stored", "duplicate", "invalid", "dropped"), "fragment" when a
     * fragment arrived but the packet is not complete yet, "ack" when
     * an ACK frame arrived, or "beacon" when a presence beacon arrived.
     */
    fun receive(raw: ByteArray): String {
        synchronized(lock) {
            if (isAck(raw)) {
                handleAck(raw)
                return "ack"
            }
            if (isBeacon(raw)) {
                handleBeacon(raw)
                return "beacon"
            }
            if (isFragment(raw)) {
                return handleFragment(raw)
            }
            val packet = try {
                RmpPacket.fromBytes(raw)
            } catch (e: IllegalArgumentException) {
                return "invalid"
            }
            return handlePacket(packet)
        }
    }

    private fun noteNeighbor(fromNode: String?) {
        if (fromNode.isNullOrEmpty()) return
        val isNew = synchronized(lock) {
            val fresh = fromNode !in neighbors
            neighbors.add(fromNode)
            fresh
        }
        if (isNew) router.retryPending(fromNode)
    }

    private fun handlePacket(packet: RmpPacket): String {
        noteNeighbor(packet.origin)
        return router.handle(packet)
    }

    // -- presence beacons (v0.5, SPEC section 4.4) --------------------------

    /**
     * Announce this node to direct neighbors: a signed beacon with
     * this node's X25519 public key, broadcast on all transports.
     * Returns the beacon that was sent (with its counter, so tests can
     * track it).
     */
    fun sendBeacon(): Beacon {
        pruneNeighbors()
        val beacon = synchronized(lock) {
            beaconCounter += 1
            Beacon.create(identity, beaconCounter)
        }
        broadcastRaw(beacon.toBytes())
        return beacon
    }

    /**
     * Send a beacon every `intervalS` seconds, in the background
     * (daemon thread). Calling it twice does nothing the second time;
     * [stopBeaconing] ends it. A failed beacon never kills the node:
     * it is skipped and the next one is still sent.
     */
    fun startBeaconing(intervalS: Double = DEFAULT_BEACON_INTERVAL_S) {
        synchronized(lock) {
            if (beaconThread?.isAlive == true) return
            beaconStop = false
            val thread = Thread({
                while (!beaconStop) {
                    try {
                        Thread.sleep((intervalS * 1000).toLong())
                    } catch (e: InterruptedException) {
                        break
                    }
                    if (!beaconStop) {
                        try {
                            sendBeacon()
                        } catch (e: Exception) {
                            // Skip a failed beacon; the next one is still sent.
                        }
                    }
                }
            }, "rmp-beacon")
            thread.isDaemon = true
            beaconThread = thread
            thread.start()
        }
    }

    fun stopBeaconing() {
        val thread: Thread?
        synchronized(lock) {
            beaconStop = true
            thread = beaconThread
            beaconThread = null
        }
        thread?.interrupt()
        thread?.join(2000)
    }

    /**
     * Remove neighbors silent for longer than the expiry time — and
     * drop their learned encryption keys with them, so automatic
     * encryption stops for a node that is gone. Returns the removed
     * node_ids. Also keeps the plain `neighbors` set in sync with the
     * presence table.
     */
    fun pruneNeighbors(now: Long? = null): List<String> {
        val removed = presence.prune(now)
        synchronized(lock) {
            for (nodeId in removed) {
                neighbors.remove(nodeId)
                contactKeys.remove(nodeId)
            }
        }
        return removed
    }

    /** The X25519 public key learned from `nodeId`'s beacon, or null when the node was never discovered (or has expired). */
    fun knownEncryptionKey(nodeId: String): ByteArray? = synchronized(lock) { contactKeys[nodeId] }

    private fun handleBeacon(raw: ByteArray) {
        val beacon = try {
            Beacon.fromBytes(raw)
        } catch (e: IllegalArgumentException) {
            return
        }
        pruneNeighbors()
        if (presence.update(beacon) != "accepted") return
        val isNew = synchronized(lock) {
            val fresh = beacon.nodeId !in neighbors
            neighbors.add(beacon.nodeId)
            contactKeys[beacon.nodeId] = beacon.encryptionPubkey
            fresh
        }
        if (isNew) router.retryPending(beacon.nodeId)
    }

    // -- ACKs (v0.4, SPEC section 6.6) ---------------------------------------

    /** Transmit raw bytes (an ACK frame or a beacon) on all transports that can carry them. */
    private fun broadcastRaw(raw: ByteArray) {
        for (transport in transports) {
            if (raw.size > transport.maxPayloadBytes) continue
            transport.broadcast(raw)
        }
    }

    private fun rememberAck(key: Pair<String, String>) {
        seenAcks[key] = Unit
        while (seenAcks.size > MAX_SEEN_ACKS) {
            seenAcks.remove(seenAcks.keys.first())
        }
    }

    private fun sendAck(ack: Ack) {
        rememberAck(ack.packetId to ack.bitmap().toHex())
        broadcastRaw(encodeAck(ack))
    }

    private fun handleAck(raw: ByteArray) {
        val ack = try {
            decodeAck(raw)
        } catch (e: IllegalArgumentException) {
            return
        }
        val key = ack.packetId to ack.bitmap().toHex()
        if (key in seenAcks) return // already forwarded this exact ACK
        rememberAck(key)
        ackTracker.record(ack)
        if (ack.packetId in ackTracker) return // I originated the packet: the ACK ends here
        if (ack.ttl <= 1) return // last hop: no further forwarding
        broadcastRaw(encodeAck(ack.forwarded()))
    }

    // -- fragments (v0.4 ACKs) ------------------------------------------------

    private fun rememberCompleted(packetId: String, total: Int) {
        completedFragments[packetId] = total
        while (completedFragments.size > MAX_COMPLETED_FRAGMENTS) {
            completedFragments.remove(completedFragments.keys.first())
        }
    }

    private fun handleFragment(raw: ByteArray): String {
        val fragment = try {
            decodeFragment(raw)
        } catch (e: IllegalArgumentException) {
            return "fragment" // corrupt fragment: silently ignored
        }
        // The destination already has this packet: the fragment is a
        // resend whose "complete" ACK was lost. Answer with a full
        // ACK instead of starting a new reassembly.
        val completedTotal = synchronized(lock) { completedFragments[fragment.packetId] }
        if (completedTotal != null) {
            sendAck(Ack(fragment.packetId, completedTotal, (0 until completedTotal).toSet()))
            return "fragment"
        }
        val completed = reassembler.add(raw)
        if (completed == null) {
            // Partial: if this fragment is for us, ACK what we hold —
            // but only when the bitmap changed, so a duplicate
            // fragment does not trigger a repeat ACK.
            if (fragment.destination == nodeId) {
                val snapshot = reassembler.snapshot(fragment.packetId)
                if (snapshot != null) {
                    val (total, received) = snapshot
                    val alreadySent = synchronized(lock) { lastAckSent[fragment.packetId] }
                    if (alreadySent != received) {
                        sendAck(Ack(fragment.packetId, total, received))
                        synchronized(lock) { lastAckSent[fragment.packetId] = received }
                    }
                }
            }
            return "fragment"
        }
        val packet = try {
            RmpPacket.fromBytes(completed)
        } catch (e: IllegalArgumentException) {
            return "invalid"
        }
        if (packet.destination == nodeId) {
            // Remember the completion, then confirm it: the sender
            // stops retransmitting as soon as this ACK arrives.
            rememberCompleted(packet.packetId, fragment.total)
            sendAck(Ack(packet.packetId, fragment.total, (0 until fragment.total).toSet()))
        }
        return handlePacket(packet)
    }

    private fun deliver(packet: RmpPacket) {
        synchronized(lock) { inbox.add(packet) }
        onMessage?.invoke(packet)
    }

    // -- transmission (the router calls this) ---------------------------------

    /**
     * Transmit a packet on all of this node's transports. Returns the
     * node_ids that received the packet — approximated as the known
     * direct neighbors when at least one transport accepted the frame
     * (see the file header: the transport API cannot report
     * recipients). The router uses this to decide whether it needs to
     * store the packet for later.
     */
    fun transmit(packet: RmpPacket): Set<String> {
        val reached = HashSet<String>()
        for (transport in transports) {
            val isLoraLike = transport.maxPayloadBytes <= MAX_FRAGMENT_BYTES
            val raw = if (isLoraLike) packet.toCbor() else packet.toJsonBytes()
            if (raw.size <= transport.maxPayloadBytes) {
                if (transport.broadcast(raw)) {
                    synchronized(lock) { reached.addAll(neighbors) }
                }
            } else if (isLoraLike) {
                // LoRa frames are only 200 bytes: a CBOR packet that
                // still does not fit is split into fragments — each
                // fragment fits the frame, and the receiver
                // reassembles before routing.
                var anyOk = false
                for (frag in fragmentBytes(raw, packet.packetId, transport.maxPayloadBytes, destination = packet.destination)) {
                    if (transport.broadcast(frag)) anyOk = true
                }
                if (anyOk) synchronized(lock) { reached.addAll(neighbors) }
            }
            // Otherwise the transport cannot carry this packet: skip it.
        }
        return reached
    }

    // -- store-and-forward ---------------------------------------------------

    /** Retry all stored packets, for every destination that has something pending. Returns {destination: [delivered packet_ids]}. */
    fun retryPending(): Map<String, List<String>> {
        val result = LinkedHashMap<String, List<String>>()
        for (destination in store.destinations()) {
            val delivered = router.retryPending(destination)
            if (delivered.isNotEmpty()) result[destination] = delivered
        }
        return result
    }
}

// ---------------------------------------------------------------------------
// Routing: controlled flooding (SPEC, section 4). Kept in this file
// because it only exists to serve MeshNode.
// ---------------------------------------------------------------------------

/** How many packet_ids we remember for deduplication. */
const val MAX_SEEN_IDS = 10_000

class Router(
    val nodeId: String,
    private val deliverFn: (RmpPacket) -> Unit,
    private val transmitFn: (RmpPacket) -> Set<String>,
    val store: PacketStore? = null,
) {
    private val seen = ArrayDeque<String>()
    private val seenSet = HashSet<String>()

    /**
     * Process a received packet. Returns what was done: "duplicate",
     * "invalid", "delivered", "relayed", "stored", "dropped".
     */
    @Synchronized
    fun handle(packet: RmpPacket): String {
        // 1. Deduplication: each packet is processed only once per node.
        if (packet.packetId in seenSet) return "duplicate"
        remember(packet.packetId)

        // 2. Basic validity: TTL within limits and origin consistent.
        if (packet.ttl < 0 || packet.ttl > DEFAULT_TTL) return "invalid"
        if (Crypto.nodeIdFromPublicKey(packet.originPubkey) != packet.origin) return "invalid"
        if (!packet.verify()) return "invalid"

        // A packet arriving with TTL 0 has already used all its hops.
        if (packet.ttl <= 0) return "dropped"

        val isMine = packet.destination == nodeId
        val isBroadcast = packet.destination == BROADCAST_DESTINATION

        // 3. Local delivery (unicast to me, or broadcast/SOS to everyone).
        if (isMine || isBroadcast) deliverFn(packet)

        // 4. Relay, if there is anywhere to send it.
        if (isMine) return "delivered" // reached its destination; no need to go on

        val reached = transmitFn(packet.forwarded())

        // 5. Store-and-forward: specific destination nobody reached.
        if (!isBroadcast && store != null && packet.destination !in reached) {
            store.add(packet)
            return "stored"
        }
        return "relayed"
    }

    /** Retry delivering the stored packets for `destination`. Returns the packet_ids delivered. */
    fun retryPending(destination: String): List<String> {
        val store = this.store ?: return emptyList()
        val delivered = ArrayList<String>()
        for (packet in store.pendingFor(destination)) {
            store.markAttempt(packet.packetId)
            val reached = transmitFn(packet.forwarded())
            if (destination in reached) {
                store.remove(packet.packetId)
                delivered.add(packet.packetId)
            }
        }
        return delivered
    }

    /** Mark a packet_id as seen (used for packets this node itself originated). */
    @Synchronized
    fun markSeen(packetId: String) = remember(packetId)

    private fun remember(packetId: String) {
        if (seen.size == MAX_SEEN_IDS) {
            val oldest = seen.removeFirst()
            seenSet.remove(oldest)
        }
        seen.addLast(packetId)
        seenSet.add(packetId)
    }

    /** How many distinct packets this node has seen (useful for debugging). */
    @Synchronized
    fun seenCount(): Int = seenSet.size
}

// ---------------------------------------------------------------------------
// Store-and-forward: keep packets to deliver later (SPEC, section 4.3).
// In-memory only in this port (the Python reference also persists to a
// JSON file; file persistence is future work for the Android app).
// ---------------------------------------------------------------------------

/** How long a stored packet stays valid (24h) and how many packets fit in storage. */
const val DEFAULT_MAX_AGE_SECONDS = 24 * 3600
const val DEFAULT_MAX_PACKETS = 500

class PacketStore(
    val maxAgeSeconds: Int = DEFAULT_MAX_AGE_SECONDS,
    val maxPackets: Int = DEFAULT_MAX_PACKETS,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
) {
    private data class Entry(
        val destination: String,
        val packet: RmpPacket,
        val storedAtMs: Long,
        var attempts: Int = 0,
    )

    private val entries = LinkedHashMap<String, Entry>()

    /** Store a packet to try delivering later. Returns false if it was already stored. */
    @Synchronized
    fun add(packet: RmpPacket): Boolean {
        prune()
        if (packet.packetId in entries) return false
        if (entries.size >= maxPackets) {
            val oldest = entries.minByOrNull { it.value.storedAtMs }?.key ?: return false
            entries.remove(oldest)
        }
        entries[packet.packetId] = Entry(packet.destination, packet, clockMs())
        return true
    }

    /** Stored packets for a destination, oldest first. */
    @Synchronized
    fun pendingFor(destination: String): List<RmpPacket> {
        prune()
        return entries.values.filter { it.destination == destination }.map { it.packet }
    }

    /** All stored packets (any destination). */
    @Synchronized
    fun allPending(): List<RmpPacket> {
        prune()
        return entries.values.map { it.packet }
    }

    /** Record that we tried to deliver this packet once more. */
    @Synchronized
    fun markAttempt(packetId: String) {
        entries[packetId]?.attempts = (entries[packetId]?.attempts ?: 0) + 1
    }

    /** Remove a packet (delivered, or we gave up on it). */
    @Synchronized
    fun remove(packetId: String): Boolean = entries.remove(packetId) != null

    @Synchronized
    fun size(): Int {
        prune()
        return entries.size
    }

    @Synchronized
    operator fun contains(packetId: String): Boolean = packetId in entries

    /** Destinations with packets awaiting delivery. */
    @Synchronized
    fun destinations(): Set<String> {
        prune()
        return entries.values.map { it.destination }.toSet()
    }

    private fun prune() {
        val now = clockMs()
        val expired = entries.filter { now - it.value.storedAtMs > maxAgeSeconds * 1000L }.keys.toList()
        for (packetId in expired) entries.remove(packetId)
    }
}
