package com.hackingeverything.trafficcapture.net

/**
 * Minimal TCP header reader/writer.
 *
 * KNOWN LIMITATIONS (stated, not hidden):
 *  - TCP options (MSS, window scaling, SACK, timestamps) are parsed only
 *    enough to skip past them (dataOffset) — none of their values are
 *    honored. We always advertise a plain, unscaled window.
 *  - No retransmission timers and no out-of-order reassembly on the
 *    "app-facing" side. This is a deliberate simplification: the only
 *    link between the app and TcpSession is the local tun device, which
 *    the OS delivers to/from in order and without real loss (it is not an
 *    actual network hop). The app's own TCP stack still behaves like it's
 *    on a real network, so TcpSession still does proper SYN/ACK/FIN/RST
 *    sequencing and withholds ACKs under backpressure — see TcpSession.
 *    If you see the app's connections stalling or resetting in practice,
 *    this is the first place to add real retransmission logic.
 */
class TcpPacket private constructor(
    val sourcePort: Int,
    val destinationPort: Int,
    val sequenceNumber: Long,
    val acknowledgementNumber: Long,
    val flagSyn: Boolean,
    val flagAck: Boolean,
    val flagFin: Boolean,
    val flagRst: Boolean,
    val flagPsh: Boolean,
    val window: Int,
    val payload: ByteArray
) {
    companion object {
        const val FLAG_FIN = 0x01
        const val FLAG_SYN = 0x02
        const val FLAG_RST = 0x04
        const val FLAG_PSH = 0x08
        const val FLAG_ACK = 0x10

        fun parse(buffer: ByteArray, offset: Int, length: Int): TcpPacket? {
            if (length < 20) return null
            val srcPort = ((buffer[offset].toInt() and 0xFF) shl 8) or (buffer[offset + 1].toInt() and 0xFF)
            val dstPort = ((buffer[offset + 2].toInt() and 0xFF) shl 8) or (buffer[offset + 3].toInt() and 0xFF)
            val seq = readUInt32(buffer, offset + 4)
            val ack = readUInt32(buffer, offset + 8)
            val dataOffsetWords = (buffer[offset + 12].toInt() and 0xFF) shr 4
            val dataOffset = dataOffsetWords * 4
            if (dataOffset < 20 || dataOffset > length) return null
            val flags = buffer[offset + 13].toInt() and 0xFF
            val window = ((buffer[offset + 14].toInt() and 0xFF) shl 8) or (buffer[offset + 15].toInt() and 0xFF)
            val payload =
                if (dataOffset == length) ByteArray(0)
                else buffer.copyOfRange(offset + dataOffset, offset + length)
            return TcpPacket(
                srcPort, dstPort, seq, ack,
                flags and FLAG_SYN != 0, flags and FLAG_ACK != 0,
                flags and FLAG_FIN != 0, flags and FLAG_RST != 0, flags and FLAG_PSH != 0,
                window, payload
            )
        }

        private fun readUInt32(buffer: ByteArray, offset: Int): Long {
            return (((buffer[offset].toLong() and 0xFF) shl 24) or
                    ((buffer[offset + 1].toLong() and 0xFF) shl 16) or
                    ((buffer[offset + 2].toLong() and 0xFF) shl 8) or
                    (buffer[offset + 3].toLong() and 0xFF)) and 0xFFFFFFFFL
        }

        private fun writeUInt32(buffer: ByteArray, offset: Int, value: Long) {
            buffer[offset] = ((value shr 24) and 0xFF).toByte()
            buffer[offset + 1] = ((value shr 16) and 0xFF).toByte()
            buffer[offset + 2] = ((value shr 8) and 0xFF).toByte()
            buffer[offset + 3] = (value and 0xFF).toByte()
        }

        /**
         * Builds a TCP segment (20-byte header, no options, + payload)
         * that looks like it came from srcIp:srcPort addressed to
         * dstIp:dstPort, with a correct checksum. This is how TcpSession
         * hands SYN-ACK / ACK / data / FIN / RST segments back to the app
         * through the tun device — srcIp/srcPort here are the REAL
         * destination the app originally dialed (we are impersonating it).
         */
        fun build(
            srcIp: ByteArray, dstIp: ByteArray,
            srcPort: Int, dstPort: Int,
            seq: Long, ack: Long,
            flags: Int, window: Int,
            payload: ByteArray
        ): ByteArray {
            val segment = ByteArray(20 + payload.size)
            segment[0] = ((srcPort shr 8) and 0xFF).toByte()
            segment[1] = (srcPort and 0xFF).toByte()
            segment[2] = ((dstPort shr 8) and 0xFF).toByte()
            segment[3] = (dstPort and 0xFF).toByte()
            writeUInt32(segment, 4, seq)
            writeUInt32(segment, 8, ack)
            segment[12] = (5 shl 4).toByte() // data offset = 5 words (20 bytes), no options
            segment[13] = flags.toByte()
            segment[14] = ((window shr 8) and 0xFF).toByte()
            segment[15] = (window and 0xFF).toByte()
            segment[16] = 0 // checksum placeholder
            segment[17] = 0
            segment[18] = 0 // urgent pointer
            segment[19] = 0
            System.arraycopy(payload, 0, segment, 20, payload.size)
            val checksum = Checksum.tcp(srcIp, dstIp, segment, segment.size)
            segment[16] = ((checksum shr 8) and 0xFF).toByte()
            segment[17] = (checksum and 0xFF).toByte()
            return segment
        }
    }
}
