package com.hackingeverything.trafficcapture.http

import java.nio.charset.StandardCharsets

sealed class ParsedHttpMessage {
    data class Request(
        val method: String,
        val target: String,
        val httpVersion: String,
        val headers: Map<String, String>,
        val body: ByteArray
    ) : ParsedHttpMessage()

    data class Response(
        val httpVersion: String,
        val statusCode: Int,
        val reasonPhrase: String,
        val headers: Map<String, String>,
        val body: ByteArray
    ) : ParsedHttpMessage()
}

/**
 * Incremental HTTP/1.1 request or response parser fed raw bytes as they
 * arrive off the wire (already decrypted, if this connection is HTTPS).
 *
 * One instance handles ONE direction of ONE TCP connection and may
 * produce several messages over its lifetime (HTTP keep-alive / pipelining).
 *
 * KNOWN LIMITATIONS (stated, not hidden):
 *  - HTTP/2 is not framed here at all. If ALPN negotiated h2 (checked by
 *    MitmTlsBridge), bytes are routed to raw logging instead of this
 *    parser. Free Fire's own login endpoint we reverse engineered earlier
 *    in this session uses plain libcurl HTTP/1.1, not h2, so this is not
 *    expected to matter for that target specifically, but note it if you
 *    point this at a different, HTTP/2-only backend.
 *  - A body with neither Content-Length nor Transfer-Encoding: chunked is
 *    assumed empty. True HTTP/1.0-style "read until connection close"
 *    bodies are not specially handled; you'd see them appear once the
 *    connection actually closes, which is a corner case for the typical
 *    short JSON/protobuf POST APIs this tool targets.
 *  - Trailers after a chunked body (rare) are skipped but not captured.
 */
class HttpMessageParser(
    private val expectResponses: Boolean,
    private val onMessage: (ParsedHttpMessage) -> Unit,
    private val onNotHttp: (ByteArray) -> Unit
) {
    private var buffer = ByteArray(4096)
    private var length = 0
    private var startLineChecked = false
    private var abandoned = false

    fun feed(chunk: ByteArray) {
        if (abandoned || chunk.isEmpty()) return
        append(chunk)
        parseLoop()
    }

    private fun append(chunk: ByteArray) {
        if (length + chunk.size > buffer.size) {
            var newSize = buffer.size * 2
            while (newSize < length + chunk.size) newSize *= 2
            buffer = buffer.copyOf(newSize)
        }
        System.arraycopy(chunk, 0, buffer, length, chunk.size)
        length += chunk.size
    }

    private fun consume(n: Int) {
        if (n >= length) {
            length = 0
        } else {
            System.arraycopy(buffer, n, buffer, 0, length - n)
            length -= n
        }
    }

    private fun indexOfHeaderEnd(): Int {
        // find "\r\n\r\n"
        var i = 0
        while (i + 3 < length) {
            if (buffer[i] == '\r'.code.toByte() && buffer[i + 1] == '\n'.code.toByte() &&
                buffer[i + 2] == '\r'.code.toByte() && buffer[i + 3] == '\n'.code.toByte()
            ) return i
            i++
        }
        return -1
    }

    private fun parseLoop() {
        while (true) {
            val headerEnd = indexOfHeaderEnd()
            if (headerEnd < 0) {
                if (!startLineChecked && hasFullFirstLine()) {
                    if (!firstLineLooksValid()) {
                        abandon()
                    }
                    startLineChecked = true
                }
                if (length > MAX_HEADER_BYTES) abandon()
                return
            }

            val headerBytes = String(buffer, 0, headerEnd, StandardCharsets.ISO_8859_1)
            val lines = headerBytes.split("\r\n")
            if (lines.isEmpty()) { abandon(); return }
            val startLine = lines[0]
            val headers = LinkedHashMap<String, String>()
            for (i in 1 until lines.size) {
                val line = lines[i]
                val colon = line.indexOf(':')
                if (colon <= 0) continue
                val key = line.substring(0, colon).trim().lowercase()
                val value = line.substring(colon + 1).trim()
                headers[key] = if (headers.containsKey(key)) headers[key] + ", " + value else value
            }

            val bodyStart = headerEnd + 4
            val contentLength = headers["content-length"]?.toIntOrNull()
            val isChunked = headers["transfer-encoding"]?.lowercase()?.contains("chunked") == true

            if (isChunked) {
                val chunkResult = tryParseChunkedBody(bodyStart)
                if (chunkResult == null) return // need more data
                val (body, totalConsumedFromBodyStart) = chunkResult
                emit(startLine, headers, body)
                consume(bodyStart + totalConsumedFromBodyStart)
            } else {
                val bodyLength = contentLength ?: 0
                if (length < bodyStart + bodyLength) return // need more data
                val body = buffer.copyOfRange(bodyStart, bodyStart + bodyLength)
                emit(startLine, headers, body)
                consume(bodyStart + bodyLength)
            }
            startLineChecked = false
            if (length == 0) return
            // else loop again: another pipelined message may already be buffered
        }
    }

    /** Returns Pair(body, bytesConsumedAfterHeaderEnd) once a full chunked body (incl. terminator) is present, else null. */
    private fun tryParseChunkedBody(bodyStart: Int): Pair<ByteArray, Int>? {
        var pos = bodyStart
        val out = java.io.ByteArrayOutputStream()
        while (true) {
            val lineEnd = indexOfCrlf(pos)
            if (lineEnd < 0) return null
            val sizeLine = String(buffer, pos, lineEnd - pos, StandardCharsets.ISO_8859_1).trim()
            val semicolon = sizeLine.indexOf(';')
            val sizeHex = if (semicolon >= 0) sizeLine.substring(0, semicolon) else sizeLine
            val chunkSize = try {
                sizeHex.trim().toInt(16)
            } catch (e: NumberFormatException) {
                abandon(); return null
            }
            val dataStart = lineEnd + 2
            if (chunkSize == 0) {
                // final chunk: optional trailers then CRLF CRLF — be lenient, just require CRLF
                val finalEnd = indexOfCrlf(dataStart)
                if (finalEnd < 0) return null
                return Pair(out.toByteArray(), (finalEnd + 2) - bodyStart)
            }
            val dataEnd = dataStart + chunkSize
            if (length < dataEnd + 2) return null // need more data (chunk + trailing CRLF)
            out.write(buffer, dataStart, chunkSize)
            pos = dataEnd + 2
        }
    }

    private fun indexOfCrlf(from: Int): Int {
        var i = from
        while (i + 1 < length) {
            if (buffer[i] == '\r'.code.toByte() && buffer[i + 1] == '\n'.code.toByte()) return i
            i++
        }
        return -1
    }

    private fun hasFullFirstLine(): Boolean = indexOfCrlf(0) >= 0

    private fun firstLineLooksValid(): Boolean {
        val end = indexOfCrlf(0)
        if (end <= 0) return false
        val line = String(buffer, 0, end, StandardCharsets.ISO_8859_1)
        return if (expectResponses) {
            line.startsWith("HTTP/1.")
        } else {
            val parts = line.split(" ")
            parts.size >= 3 && parts[0].all { it.isUpperCase() || it.isLetter() } && parts.last().startsWith("HTTP/")
        }
    }

    private fun abandon() {
        if (abandoned) return
        abandoned = true
        onNotHttp(buffer.copyOf(length))
    }

    private fun emit(startLine: String, headers: Map<String, String>, body: ByteArray) {
        if (expectResponses) {
            // "HTTP/1.1 200 OK"
            val parts = startLine.split(" ", limit = 3)
            val version = parts.getOrElse(0) { "HTTP/1.1" }
            val code = parts.getOrElse(1) { "0" }.toIntOrNull() ?: 0
            val reason = parts.getOrElse(2) { "" }
            onMessage(ParsedHttpMessage.Response(version, code, reason, headers, body))
        } else {
            // "POST /MajorLogin HTTP/1.1"
            val parts = startLine.split(" ")
            val method = parts.getOrElse(0) { "" }
            val target = parts.getOrElse(1) { "" }
            val version = parts.getOrElse(2) { "HTTP/1.1" }
            onMessage(ParsedHttpMessage.Request(method, target, version, headers, body))
        }
    }

    companion object {
        private const val MAX_HEADER_BYTES = 64 * 1024
    }
}
