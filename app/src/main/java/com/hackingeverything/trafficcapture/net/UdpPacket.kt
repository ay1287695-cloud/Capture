package com.hackingeverything.trafficcapture.net

/**
 * Minimal UDP datagram reader/writer.
 *
 * KNOWN LIMITATION (stated, not hidden): UDP payloads that are themselves
 * encrypted at the application layer — most notably QUIC/HTTP3, which
 * several game engines are moving to for their own traffic — are captured
 * and relayed correctly as opaque bytes, but NOT decrypted. A real QUIC
 * MITM is a materially bigger project (its own TLS 1.3-in-QUIC handshake,
 * packet number spaces, etc.) and is out of scope here. If a game's main
 * API traffic turns out to ride over QUIC instead of TCP/TLS, this tool
 * will still show you host/port/size/timing for it, just not decoded
 * bodies.
 *
 * UDP checksum is written as 0 ("no checksum"), which RFC 768 explicitly
 * allows over IPv4; real-world stacks accept this universally.
 */
class UdpPacket private constructor(
    val sourcePort: Int,
    val destinationPort: Int,
    val payload: ByteArray
) {
    companion object {
        fun parse(buffer: ByteArray, offset: Int, length: Int): UdpPacket? {
            if (length < 8) return null
            val srcPort = ((buffer[offset].toInt() and 0xFF) shl 8) or (buffer[offset + 1].toInt() and 0xFF)
            val dstPort = ((buffer[offset + 2].toInt() and 0xFF) shl 8) or (buffer[offset + 3].toInt() and 0xFF)
            val udpLength = ((buffer[offset + 4].toInt() and 0xFF) shl 8) or (buffer[offset + 5].toInt() and 0xFF)
            val payloadLength = (udpLength - 8).coerceIn(0, length - 8)
            val payload = buffer.copyOfRange(offset + 8, offset + 8 + payloadLength)
            return UdpPacket(srcPort, dstPort, payload)
        }

        fun build(srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray {
            val length = 8 + payload.size
            val datagram = ByteArray(length)
            datagram[0] = ((srcPort shr 8) and 0xFF).toByte()
            datagram[1] = (srcPort and 0xFF).toByte()
            datagram[2] = ((dstPort shr 8) and 0xFF).toByte()
            datagram[3] = (dstPort and 0xFF).toByte()
            datagram[4] = ((length shr 8) and 0xFF).toByte()
            datagram[5] = (length and 0xFF).toByte()
            datagram[6] = 0
            datagram[7] = 0
            System.arraycopy(payload, 0, datagram, 8, payload.size)
            return datagram
        }
    }
}
