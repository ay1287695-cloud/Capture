package com.hackingeverything.trafficcapture.net

import java.net.InetAddress
import java.util.concurrent.atomic.AtomicInteger

/**
 * Minimal IPv4 header reader/writer.
 *
 * KNOWN LIMITATION (stated, not hidden): IPv6 packets are detected
 * (version != 4) and the caller should just drop/log them. Most mobile
 * games and Garena's own endpoints we've seen (loginbp.*, ffmconnect.*)
 * are IPv4-reachable, but if your target negotiates IPv6 on your network,
 * this build will not see that traffic. Extending to IPv6 would mean a
 * second header parser (40-byte fixed header, different pseudo-header for
 * checksums) — not implemented here.
 *
 * IP options and fragmentation are NOT handled: packets with IHL > 5 or
 * the "more fragments" bit set are accepted for header parsing but the
 * session layer above should treat fragmented packets as unsupported
 * (logged, not reassembled). For typical small game API/login payloads
 * over a locally-terminated connection this basically never triggers,
 * but it is a real gap versus a full IP stack.
 */
class IpPacket private constructor(
    val version: Int,
    val headerLength: Int,
    val totalLength: Int,
    val protocol: Int,
    val sourceAddress: ByteArray,
    val destinationAddress: ByteArray,
    val payloadOffset: Int
) {
    val sourceHost: String get() = InetAddress.getByAddress(sourceAddress).hostAddress ?: ""
    val destinationHost: String get() = InetAddress.getByAddress(destinationAddress).hostAddress ?: ""

    companion object {
        const val PROTOCOL_TCP = 6
        const val PROTOCOL_UDP = 17

        private val identificationCounter = AtomicInteger(1)

        fun parse(buffer: ByteArray, length: Int): IpPacket? {
            if (length < 20) return null
            val versionAndIhl = buffer[0].toInt() and 0xFF
            val version = versionAndIhl shr 4
            if (version != 4) return null
            val ihl = versionAndIhl and 0x0F
            val headerLength = ihl * 4
            if (headerLength < 20 || length < headerLength) return null
            val totalLength = ((buffer[2].toInt() and 0xFF) shl 8) or (buffer[3].toInt() and 0xFF)
            val protocol = buffer[9].toInt() and 0xFF
            val src = buffer.copyOfRange(12, 16)
            val dst = buffer.copyOfRange(16, 20)
            return IpPacket(version, headerLength, totalLength, protocol, src, dst, headerLength)
        }

        /** Builds a 20-byte IPv4 header (no options) with a correct checksum. */
        fun buildHeader(
            sourceAddress: ByteArray,
            destinationAddress: ByteArray,
            protocol: Int,
            payloadLength: Int
        ): ByteArray {
            val header = ByteArray(20)
            header[0] = 0x45 // version 4, IHL 5 (20 bytes, no options)
            header[1] = 0 // DSCP/ECN
            val totalLength = 20 + payloadLength
            header[2] = ((totalLength shr 8) and 0xFF).toByte()
            header[3] = (totalLength and 0xFF).toByte()
            val id = identificationCounter.getAndIncrement() and 0xFFFF
            header[4] = ((id shr 8) and 0xFF).toByte()
            header[5] = (id and 0xFF).toByte()
            header[6] = 0x40 // flags: Don't Fragment
            header[7] = 0
            header[8] = 64 // TTL
            header[9] = protocol.toByte()
            header[10] = 0 // checksum placeholder
            header[11] = 0
            System.arraycopy(sourceAddress, 0, header, 12, 4)
            System.arraycopy(destinationAddress, 0, header, 16, 4)
            val checksum = Checksum.ipv4Header(header, 20)
            header[10] = ((checksum shr 8) and 0xFF).toByte()
            header[11] = (checksum and 0xFF).toByte()
            return header
        }
    }
}
