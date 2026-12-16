package com.hackingeverything.trafficcapture.net

/**
 * RFC 791 / RFC 793 one's-complement checksum helpers.
 *
 * Used for:
 *  - the IPv4 header checksum (covers only the header, no pseudo header)
 *  - the TCP checksum (covers a 12-byte IPv4 "pseudo header" + the full
 *    TCP segment, header and payload)
 *
 * UDP checksums are intentionally NOT computed anywhere in this project —
 * a UDP checksum of 0 is explicitly legal over IPv4 (RFC 768) and means
 * "no checksum", which keeps UdpPacket.build() simple and correct without
 * needing this helper for UDP.
 *
 * IMPORTANT for callers: the checksum field inside the buffer you pass in
 * MUST already be zeroed before calling compute(); this class never does
 * that for you.
 */
object Checksum {

    fun ipv4Header(header: ByteArray, headerLength: Int): Int {
        return compute(header, 0, headerLength, 0L)
    }

    /** protocol: 6 for TCP. segment must have its checksum field already zeroed. */
    fun tcp(
        srcIp: ByteArray,
        dstIp: ByteArray,
        segment: ByteArray,
        segmentLength: Int
    ): Int {
        var pseudoSum = 0L
        pseudoSum += wordAt(srcIp, 0)
        pseudoSum += wordAt(srcIp, 2)
        pseudoSum += wordAt(dstIp, 0)
        pseudoSum += wordAt(dstIp, 2)
        pseudoSum += 6L // TCP protocol number
        pseudoSum += segmentLength.toLong()
        return compute(segment, 0, segmentLength, pseudoSum)
    }

    private fun wordAt(data: ByteArray, offset: Int): Long =
        (((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)).toLong()

    private fun compute(data: ByteArray, offset: Int, length: Int, seed: Long): Int {
        var sum = seed
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            val word = (((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)).toLong()
            sum += word
            i += 2
        }
        if (i < end) {
            // odd trailing byte, padded with a zero low byte
            sum += ((data[i].toInt() and 0xFF) shl 8).toLong()
        }
        while (sum shr 16 != 0L) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }
}
