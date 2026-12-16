package com.hackingeverything.trafficcapture.data

import org.json.JSONObject
import java.util.concurrent.atomic.AtomicLong

/**
 * One row in the capture list. Covers three shapes with the same class so
 * the UI/store/export code stays simple:
 *
 *  - kind = HTTP: a full parsed request+response (method, path, headers,
 *    body) — produced by HttpMessageParser for plain HTTP or
 *    successfully-MITM'd HTTPS.
 *  - kind = RAW_TCP: a TCP connection we relayed but did not (or could
 *    not) decode as HTTP — e.g. a custom game protocol port, or an
 *    HTTPS connection whose TLS handshake failed against our generated
 *    certificate (certificate pinning). rawPreview holds a hex preview of
 *    the first bytes seen in each direction.
 *  - kind = RAW_UDP: a UDP flow (request/response pairs are approximate —
 *    UDP has no real "session").
 */
data class CapturedEntry(
    val id: Long = NEXT_ID.getAndIncrement(),
    val timestampMillis: Long,
    val kind: Kind,
    val appPackage: String?,
    val protocolLabel: String, // "HTTP", "HTTPS", "HTTPS(MITM-FAILED)", "TCP", "UDP"
    val sourceIp: String,
    val sourcePort: Int,
    val destinationIp: String,
    val destinationPort: Int,
    val host: String?,
    val method: String?,
    val path: String?,
    val statusCode: Int?,
    val requestHeaders: String?,
    val requestBodyPreview: String?,
    val responseHeaders: String?,
    val responseBodyPreview: String?,
    val rawPreview: String?,
    val byteCountUp: Long,
    val byteCountDown: Long,
    val note: String?
) {
    enum class Kind { HTTP, RAW_TCP, RAW_UDP }

    fun matchesQuery(query: String): Boolean {
        if (query.isBlank()) return true
        val q = query.lowercase()
        return listOfNotNull(host, path, method, protocolLabel, appPackage, note)
            .any { it.lowercase().contains(q) }
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("timestamp_millis", timestampMillis)
        put("kind", kind.name)
        put("app_package", appPackage)
        put("protocol", protocolLabel)
        put("source", "$sourceIp:$sourcePort")
        put("destination", "$destinationIp:$destinationPort")
        put("host", host)
        put("method", method)
        put("path", path)
        put("status_code", statusCode)
        put("request_headers", requestHeaders)
        put("request_body_preview", requestBodyPreview)
        put("response_headers", responseHeaders)
        put("response_body_preview", responseBodyPreview)
        put("raw_preview", rawPreview)
        put("bytes_up", byteCountUp)
        put("bytes_down", byteCountDown)
        put("note", note)
    }

    companion object {
        private val NEXT_ID = AtomicLong(1)
    }
}
