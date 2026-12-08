package br.dev.scorpioncode.rmp

/**
 * A transport is "the radio" frames travel on.
 *
 * This is the same abstraction as the Python `TransportProfile` /
 * simulated medium (see `rmp/transports.py` and SPEC section 6), but
 * for real radios: a transport broadcasts raw frames to every peer in
 * range and delivers received frames to [onReceive]. It knows nothing
 * about packets, fragments, ACKs or beacons — the [MeshNode] decides
 * what to send and what a received frame means.
 *
 * Contract (both transports must honor it):
 * - [broadcast] sends [data] to all peers in range. It returns the
 *   best-effort result; delivery is never guaranteed.
 * - Frames are delivered to [onReceive] exactly as received (the
 *   transport must not alter bytes). Frames larger than
 *   [maxPayloadBytes] are refused by the caller, never silently cut.
 * - [start] begins advertising/scanning/listening; [stop] releases
 *   every radio resource (advertiser, scanner, sockets, threads).
 * - All callbacks happen off the UI thread; implementations must be
 *   thread-safe.
 */
interface RmpTransport {
    /** Human-readable name: "ble" or "wifi-direct". */
    val name: String

    /** Largest single frame this transport accepts (BLE 512, Wi-Fi Direct ~1 MB). */
    val maxPayloadBytes: Int

    /** Start the radio (advertise/scan/listen). Calls [onReceive] for each frame. */
    fun start(onReceive: (ByteArray) -> Unit)

    /** Stop the radio and release every resource. Safe to call twice. */
    fun stop()

    /**
     * Broadcast [data] to all peers in range.
     * Returns true when the frame was handed to the radio; false when
     * it was refused (too large, radio off, no peers). "Handed to the
     * radio" is not "delivered" — delivery is never guaranteed.
     */
    fun broadcast(data: ByteArray): Boolean
}
