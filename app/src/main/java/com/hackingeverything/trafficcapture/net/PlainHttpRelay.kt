package com.hackingeverything.trafficcapture.net

import android.net.VpnService
import android.util.Log
import com.hackingeverything.trafficcapture.data.CaptureStore
import com.hackingeverything.trafficcapture.data.CapturedEntry
import com.hackingeverything.trafficcapture.http.HttpMessageParser
import com.hackingeverything.trafficcapture.http.ParsedHttpMessage
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicLong

/**
 * Relays a connection that is plain TCP, not TLS (typically port 80),
 * forwarding every byte in both directions unconditionally while also
 * tapping the stream into an HttpMessageParser purely for logging. If the
 * stream turns out not to be HTTP at all, logging downgrades to raw byte
 * previews for the rest of the connection — forwarding is never affected
 * either way.
 */
object PlainHttpRelay {

    private const val CONNECT_TIMEOUT_MS = 8000
    private const val TAG = "PlainHttpRelay"

    fun relay(session: TcpSession, vpnService: VpnService, appPackage: String?) {
        val socket = Socket()
        // CRITICAL: protect() BEFORE connect(), or this outbound socket's
        // own packets get captured by our own VPN and we deadlock/loop.
        vpnService.protect(socket)
        socket.connect(InetSocketAddress(session.key.destinationIp, session.key.destinationPort), CONNECT_TIMEOUT_MS)

        val pendingRequests = ConcurrentLinkedQueue<Pair<ParsedHttpMessage.Request, Long>>()
        val upBytes = AtomicLong(0)
        val downBytes = AtomicLong(0)

        val requestParser = HttpMessageParser(
            expectResponses = false,
            onMessage = { msg -> pendingRequests.add(Pair(msg as ParsedHttpMessage.Request, System.currentTimeMillis())) },
            onNotHttp = { Log.d(TAG, "non-HTTP data on plain port 80 connection to ${session.key.destinationIp}") }
        )
        val responseParser = HttpMessageParser(
            expectResponses = true,
            onMessage = { msg ->
                val resp = msg as ParsedHttpMessage.Response
                val pending = pendingRequests.poll()
                logEntry(session, appPackage, pending?.first, pending?.second, resp, upBytes.get(), downBytes.get())
            },
            onNotHttp = { Log.d(TAG, "non-HTTP response data from ${session.key.destinationIp}") }
        )

        val downstreamThread = Thread({
            pumpDownstream(socket.getInputStream(), session, responseParser, downBytes)
            session.signalUpstreamClosed()
        }, "plain-down-${session.key.destinationPort}")
        downstreamThread.isDaemon = true
        downstreamThread.start()

        pumpUpstream(session, socket.getOutputStream(), requestParser, upBytes)
        try { socket.close() } catch (e: Exception) { /* already closing */ }
    }

    private fun pumpUpstream(session: TcpSession, out: OutputStream, parser: HttpMessageParser, counted: AtomicLong) {
        while (!session.uplinkBridge.isEmptyAndClosed()) {
            val chunk = session.uplinkBridge.take() ?: continue
            try {
                out.write(chunk)
                out.flush()
            } catch (e: Exception) {
                return
            }
            counted.addAndGet(chunk.size.toLong())
            parser.feed(chunk)
        }
    }

    private fun pumpDownstream(input: InputStream, session: TcpSession, parser: HttpMessageParser, counted: AtomicLong) {
        val buf = ByteArray(16 * 1024)
        while (true) {
            val n = try { input.read(buf) } catch (e: Exception) { -1 }
            if (n < 0) return
            if (n == 0) continue
            val chunk = buf.copyOf(n)
            session.sendToApp(chunk)
            counted.addAndGet(n.toLong())
            parser.feed(chunk)
        }
    }

    private fun logEntry(
        session: TcpSession,
        appPackage: String?,
        request: ParsedHttpMessage.Request?,
        requestTime: Long?,
        response: ParsedHttpMessage.Response,
        upBytes: Long,
        downBytes: Long
    ) {
        CaptureStore.add(
            CapturedEntry(
                timestampMillis = requestTime ?: System.currentTimeMillis(),
                kind = CapturedEntry.Kind.HTTP,
                appPackage = appPackage,
                protocolLabel = "HTTP",
                sourceIp = session.key.sourceIp, sourcePort = session.key.sourcePort,
                destinationIp = session.key.destinationIp, destinationPort = session.key.destinationPort,
                host = request?.headers?.get("host") ?: session.key.destinationIp,
                method = request?.method, path = request?.target,
                statusCode = response.statusCode,
                requestHeaders = request?.headers?.entries?.joinToString("\n") { "${it.key}: ${it.value}" },
                requestBodyPreview = request?.body?.let { previewBody(it, request.headers) },
                responseHeaders = response.headers.entries.joinToString("\n") { "${it.key}: ${it.value}" },
                responseBodyPreview = previewBody(response.body, response.headers),
                rawPreview = null,
                byteCountUp = upBytes, byteCountDown = downBytes,
                note = null
            )
        )
    }

    /** Package-visible so MitmTlsBridge can reuse the exact same preview logic. */
    fun previewBody(body: ByteArray, headers: Map<String, String>): String {
        if (body.isEmpty()) return ""
        val contentType = headers["content-type"] ?: ""
        val looksTexty = contentType.contains("json") || contentType.contains("text") ||
                contentType.contains("xml") || contentType.contains("urlencoded")
        return if (looksTexty) {
            val text = String(body, Charsets.UTF_8)
            if (text.length > 4000) text.substring(0, 4000) + "… (${body.size} bytes total)" else text
        } else {
            val hex = body.take(256).joinToString(" ") { "%02x".format(it) }
            "[binary, ${body.size} bytes] $hex" + if (body.size > 256) "…" else ""
        }
    }
}
