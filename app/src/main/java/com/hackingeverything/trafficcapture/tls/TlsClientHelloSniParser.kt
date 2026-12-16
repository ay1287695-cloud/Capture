package com.hackingeverything.trafficcapture.tls

/**
 * Pulls the SNI (Server Name Indication) hostname out of a raw TLS
 * ClientHello, per RFC 6066, without doing anything else with the
 * handshake. Used only to decide which hostname to put on the
 * CertificateAuthority-generated leaf certificate before we terminate TLS
 * ourselves in MitmTlsBridge.
 *
 * Returns null (not throws) on anything it doesn't recognize — truncated
 * input (caller should buffer more and retry), a non-handshake/non-TLS
 * record, SSLv3-style hellos with no SNI extension, or any malformed
 * field. A null return is ALWAYS safe: callers fall back to using the
 * original destination IP as the certificate's CN, or skip MITM for that
 * connection entirely.
 */
object TlsClientHelloSniParser {

    /** @return the SNI hostname, or null if not (yet) determinable from [buffer]. */
    fun extractSni(buffer: ByteArray, length: Int): String? {
        try {
            if (length < 5) return null
            // TLS record header: type(1) version(2) length(2)
            if (buffer[0].toInt() and 0xFF != 0x16) return null // not a handshake record
            val recordLength = u16(buffer, 3)
            var pos = 5
            if (length < pos + recordLength) return null // wait for the rest of the record

            // Handshake header: msg type(1) length(3)
            if (buffer[pos].toInt() and 0xFF != 0x01) return null // not ClientHello
            pos += 4

            pos += 2 // client_version
            pos += 32 // random
            val sessionIdLen = u8(buffer, pos); pos += 1 + sessionIdLen
            val cipherSuitesLen = u16(buffer, pos); pos += 2 + cipherSuitesLen
            val compressionLen = u8(buffer, pos); pos += 1 + compressionLen

            if (pos + 2 > length) return null
            val extensionsLen = u16(buffer, pos); pos += 2
            val extensionsEnd = pos + extensionsLen
            if (extensionsEnd > length) return null

            while (pos + 4 <= extensionsEnd) {
                val extType = u16(buffer, pos)
                val extLen = u16(buffer, pos + 2)
                val extDataStart = pos + 4
                if (extType == 0x0000) { // server_name
                    return parseServerNameExtension(buffer, extDataStart, extLen)
                }
                pos = extDataStart + extLen
            }
            return null
        } catch (e: Exception) {
            return null
        }
    }

    private fun parseServerNameExtension(buffer: ByteArray, start: Int, len: Int): String? {
        if (len < 2) return null
        var pos = start
        val listLen = u16(buffer, pos); pos += 2
        val end = (start + 2 + listLen).coerceAtMost(start + len)
        while (pos + 3 <= end) {
            val nameType = u8(buffer, pos)
            val nameLen = u16(buffer, pos + 1)
            val nameStart = pos + 3
            if (nameType == 0 && nameStart + nameLen <= end) {
                return String(buffer, nameStart, nameLen, Charsets.US_ASCII)
            }
            pos = nameStart + nameLen
        }
        return null
    }

    private fun u8(buffer: ByteArray, offset: Int): Int = buffer[offset].toInt() and 0xFF
    private fun u16(buffer: ByteArray, offset: Int): Int =
        ((buffer[offset].toInt() and 0xFF) shl 8) or (buffer[offset + 1].toInt() and 0xFF)
}
