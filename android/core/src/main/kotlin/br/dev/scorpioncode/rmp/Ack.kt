package br.dev.scorpioncode.rmp

// ---------------------------------------------------------------------------
// RMP fragment ACK and retransmission (see docs/SPEC.md, section 6.6).
//
// The ACK is a link-layer frame, not a packet: a tiny unsigned CBOR map
// (51 bytes even for 128 fragments). A forged ACK can only make the
// sender stop retransmitting early — the message itself stays signed
// end to end. The bitmap says exactly which fragments arrived: bit
// `i`, LSB-first per byte, set when fragment `i` is held.
// ---------------------------------------------------------------------------

/** Marker that identifies an ACK frame. */
const val ACK_MARKER = "RMP-ACK"

/** Largest frame an ACK may occupy (the LoRa frame size, SPEC 6.3). */
const val MAX_ACK_BYTES = 200

/** Hard cap on fragments an ACK can describe (same as fragmentation). */
const val MAX_ACK_FRAGMENTS = 128

/** How many times the sender transmits (first try + resends) before giving up. */
const val DEFAULT_MAX_ATTEMPTS = 3

/** Seconds to wait for ACKs between attempts. */
const val DEFAULT_ACK_WAIT_S = 0.2

/** Maximum hops an ACK travels (same bound as packet TTL). */
const val MAX_ACK_TTL = 5

/** How many packets a node tracks at once (sender side). */
const val MAX_TRACKED_PACKETS = 64

/** How many distinct ACKs a node remembers for flood deduplication. */
const val MAX_SEEN_ACKS = 1000

// -- bitmap -------------------------------------------------------------------

/**
 * Indices of received fragments -> compact bitmap bytes. Bit `i`
 * (least-significant-bit first within each byte) is set when fragment
 * `i` has arrived. `total` decides the length: `ceil(total / 8)` bytes.
 */
fun bitmapFromIndices(indices: Set<Int>, total: Int): ByteArray {
    if (total < 1 || total > MAX_ACK_FRAGMENTS) {
        throw IllegalArgumentException("total out of range: $total")
    }
    val bitmap = ByteArray((total + 7) / 8)
    for (index in indices) {
        if (index < 0 || index >= total) {
            throw IllegalArgumentException("fragment index out of range: $index of $total")
        }
        bitmap[index / 8] = (bitmap[index / 8].toInt() or (1 shl (index % 8))).toByte()
    }
    return bitmap
}

/**
 * Bitmap bytes -> set of received fragment indices. Bits past `total`
 * must be zero — a bitmap claiming fragments that do not exist is
 * malformed and rejected.
 */
fun indicesFromBitmap(bitmap: ByteArray, total: Int): Set<Int> {
    if (total < 1 || total > MAX_ACK_FRAGMENTS) {
        throw IllegalArgumentException("total out of range: $total")
    }
    if (bitmap.size != (total + 7) / 8) {
        throw IllegalArgumentException(
            "bitmap has ${bitmap.size} bytes, expected ${(total + 7) / 8} for $total fragments",
        )
    }
    val received = HashSet<Int>()
    for (index in 0 until total) {
        if (bitmap[index / 8].toInt() and (1 shl (index % 8)) != 0) {
            received.add(index)
        }
    }
    val excessBits = bitmap.size * 8 - total
    if (excessBits > 0 && (bitmap.last().toInt() and 0xFF) ushr (8 - excessBits) != 0) {
        throw IllegalArgumentException("bitmap has bits set past the fragment count")
    }
    return received
}

// -- ACK frame ------------------------------------------------------------------

/** One ACK frame: what the receiver of a fragmented packet holds. */
data class Ack(
    /** Hex (32 chars) of the original packet. */
    val packetId: String,
    /** Total number of fragments of the original packet. */
    val total: Int,
    /** Indices of fragments held by the receiver. */
    val received: Set<Int>,
    /** Remaining hops (decreased on each forward). */
    val ttl: Int = MAX_ACK_TTL,
) {
    /** This ACK's received set as bitmap bytes. */
    fun bitmap(): ByteArray = bitmapFromIndices(received, total)

    /** True when the receiver holds every fragment. */
    fun isComplete(): Boolean = received.size == total

    /** Indices the receiver is still missing, in order. */
    fun missing(): List<Int> = (0 until total).filter { it !in received }

    /** Copy with TTL decreased by 1, ready to forward. */
    fun forwarded(): Ack = copy(ttl = ttl - 1)
}

/** Encode an ACK frame as CBOR bytes (fits in a LoRa frame). */
fun encodeAck(ack: Ack): ByteArray {
    val map = cborMapOf(
        CborValue.IntVal(1) to CborValue.Text(ACK_MARKER),
        CborValue.IntVal(2) to CborValue.Bytes(ack.packetId.hexToBytes()),
        CborValue.IntVal(3) to CborValue.IntVal(ack.total.toLong()),
        CborValue.IntVal(4) to CborValue.Bytes(ack.bitmap()),
        CborValue.IntVal(5) to CborValue.IntVal(ack.ttl.toLong()),
    )
    return Cbor.encode(map)
}

/** Decode and validate one ACK frame (raises [IllegalArgumentException] if invalid). */
fun decodeAck(raw: ByteArray): Ack {
    val data = try {
        Cbor.decode(raw)
    } catch (e: Exception) {
        throw IllegalArgumentException("ACK is not valid CBOR: ${e.message}", e)
    }
    if (data !is CborValue.Map || data.getInt(1) != CborValue.Text(ACK_MARKER)) {
        throw IllegalArgumentException("not an ACK")
    }
    try {
        val packetIdRaw = (data.getInt(2) as? CborValue.Bytes)?.value
            ?: throw IllegalArgumentException("ACK packet_id must be bytes")
        val total = ((data.getInt(3) as? CborValue.IntVal)?.value
            ?: throw IllegalArgumentException("missing total")).toInt()
        val bitmap = (data.getInt(4) as? CborValue.Bytes)?.value
            ?: throw IllegalArgumentException("ACK bitmap must be bytes")
        val ttl = ((data.getInt(5) as? CborValue.IntVal)?.value
            ?: throw IllegalArgumentException("missing ttl")).toInt()
        if (packetIdRaw.size != 16) throw IllegalArgumentException("ACK packet_id must be 16 raw bytes")
        if (ttl < 0 || ttl > MAX_ACK_TTL) throw IllegalArgumentException("ACK TTL out of range: $ttl")
        val received = try {
            indicesFromBitmap(bitmap, total)
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("invalid ACK bitmap: ${e.message}", e)
        }
        return Ack(packetId = packetIdRaw.toHex(), total = total, received = received, ttl = ttl)
    } catch (e: IllegalArgumentException) {
        throw e
    } catch (e: Exception) {
        throw IllegalArgumentException("invalid ACK: ${e.message}", e)
    }
}

/** True if `raw` looks like an ACK frame (never raises). */
fun isAck(raw: ByteArray): Boolean {
    if (raw.isEmpty() || raw[0] == '{'.code.toByte()) return false
    return try {
        val data = Cbor.decode(raw)
        data is CborValue.Map && data.getInt(1) == CborValue.Text(ACK_MARKER)
    } catch (e: Exception) {
        false
    }
}

// -- sender side --------------------------------------------------------------

/**
 * The outcome of a reliable send ([MeshNode.sendTextReliable]).
 * `delivered` is true only when the receiver confirmed every
 * fragment. When false, `missing` lists the fragments still
 * unconfirmed after the last attempt, and `stored` says whether the
 * packet was kept in store-and-forward for a later retry.
 */
data class DeliveryResult(
    val packetId: String,
    val delivered: Boolean,
    /** Rounds actually transmitted (1 = first try only). */
    val attempts: Int,
    /** Fragments transmitted across all attempts. */
    val fragmentsSent: Int,
    val missing: List<Int> = emptyList(),
    val stored: Boolean = false,
    val note: String = "",
)

/**
 * Tracks ACKs for packets this node sent reliably. One entry per
 * packet: how many fragments it has, which ones the receiver
 * confirmed, and whether it is complete. Bounded: when full, the
 * oldest entry is dropped.
 */
class AckTracker(private val maxTracked: Int = MAX_TRACKED_PACKETS) {
    private data class State(val total: Int, val received: MutableSet<Int> = HashSet())

    private val states = LinkedHashMap<String, State>()

    @Synchronized
    fun expect(packetId: String, total: Int) {
        if (packetId !in states && states.size >= maxTracked) {
            val oldest = states.keys.first()
            states.remove(oldest)
        }
        states[packetId] = State(total)
    }

    /**
     * Record an ACK. Returns true when it belongs to a packet this
     * node is tracking (otherwise it is ignored — it is for someone
     * else, or for a send that already finished).
     */
    @Synchronized
    fun record(ack: Ack): Boolean {
        val state = states[ack.packetId] ?: return false
        if (ack.total != state.total) return false
        state.received.addAll(ack.received)
        return true
    }

    /** True when every fragment of the packet has been confirmed. */
    @Synchronized
    fun isComplete(packetId: String): Boolean {
        val state = states[packetId] ?: return false
        return state.received.size >= state.total
    }

    /** Indices not yet confirmed for the packet (all of them when no ACK has arrived at all). */
    @Synchronized
    fun missing(packetId: String): List<Int> {
        val state = states[packetId] ?: return emptyList()
        return (0 until state.total).filter { it !in state.received }
    }

    /** Indices confirmed so far for the packet (copy). */
    @Synchronized
    fun received(packetId: String): Set<Int> {
        val state = states[packetId] ?: return emptySet()
        return state.received.toSet()
    }

    /** Stop tracking a packet (its send is over). */
    @Synchronized
    fun forget(packetId: String) {
        states.remove(packetId)
    }

    @Synchronized
    operator fun contains(packetId: String): Boolean = packetId in states
}
