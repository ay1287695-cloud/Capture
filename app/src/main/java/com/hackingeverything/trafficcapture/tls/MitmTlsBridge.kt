package com.hackingeverything.trafficcapture.tls

import android.net.VpnService
import android.util.Log
import com.hackingeverything.trafficcapture.data.CaptureStore
import com.hackingeverything.trafficcapture.data.CapturedEntry
import com.hackingeverything.trafficcapture.http.HttpMessageParser
import com.hackingeverything.trafficcapture.http.ParsedHttpMessage
import com.hackingeverything.trafficcapture.net.PlainHttpRelay
import com.hackingeverything.trafficcapture.net.RawPassthroughRelay
import com.hackingeverything.trafficcapture.net.TcpSession
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Terminates TLS for one app-facing connection using a certificate we
 * generate for the SNI hostname (CertificateAuthority), so we can log
 * decrypted HTTP, then separately opens a REAL TLS connection to the
 * actual destination and bridges plaintext between the two.
 *
 * ARCHITECTURE NOTE — why there's a loopback socket pair in the middle:
 * Android's JSSE (javax.net.ssl) does TLS over a java.net.Socket; there is
 * no simple blocking "terminate TLS against this app-provided byte
 * stream" API. So instead of hand-rolling the TLS record/handshake state
 * machine ourselves (high risk of subtle, hard-to-debug crypto bugs), we
 * open an SSLServerSocket bound to 127.0.0.1 with our generated cert, and
 * a plain loopback Socket connected to it. We pump the app's raw bytes
 * (from TcpSession.uplinkBridge) into that loopback Socket, and pump
 * whatever it emits back to TcpSession.sendToApp(). From the SSLServerSocket's
 * point of view it is doing a completely normal TLS handshake/session with
 * a "client" (the loopback socket) — it has no idea that client's bytes
 * are themselves being relayed from/to a virtual TCP connection over a
 * VPN tun device. This lets JSSE — not us — own all TLS correctness.
 *
 * CERTIFICATE PINNING: if the app rejects our generated certificate, its
 * TLS handshake aborts, which surfaces here as an exception during
 * accept()/startHandshake() (or shortly after). We cannot make a pinned
 * app trust us — that is the entire point of pinning. When this happens
 * we RST the virtual TCP connection (the app's HTTP stack sees a dropped
 * connection and, for libcurl-style clients, normally just reconnects for
 * its next request/retry) and remember the hostname for the rest of this
 * capture run so later connections to it skip straight to an undecrypted
 * raw relay instead of repeating a doomed handshake. The game keeps
 * working either way; only decoding is affected.
 */
object MitmTlsBridge {

    private const val TAG = "MitmTlsBridge"
    private const val SNI_PEEK_BUDGET_MS = 3000L
    private const val SNI_PEEK_MAX_BYTES = 16 * 1024
    private const val HANDSHAKE_TIMEOUT_MS = 10000L
    private const val CONNECT_TIMEOUT_MS = 8000

    // Hostnames we've already learned reject our generated cert this run.
    private val pinnedHosts = ConcurrentHashMap.newKeySet<String>()

    fun relay(session: TcpSession, vpnService: VpnService, ca: CertificateAuthority, appPackage: String?) {
        val peeked = peekClientHello(session)
        if (peeked.bytes.isEmpty()) {
            // connection closed before sending anything (e.g. app gave up immediately)
            session.signalUpstreamClosed()
            return
        }
        val hostnameForCert = peeked.sni ?: session.key.destinationIp

        if (pinnedHosts.contains(hostnameForCert)) {
            logNote(session, appPackage, hostnameForCert, "known cert-pinned host — relaying encrypted, not decrypted")
            RawPassthroughRelay.relayWithPrefix(session, vpnService, appPackage, peeked.bytes)
            return
        }

        var loopbackServer: SSLServerSocket? = null
        var loopbackClient: Socket? = null
        try {
            val sslContext = ca.sslContextFor(hostnameForCert)
            loopbackServer = sslContext.serverSocketFactory.createServerSocket(
                0, 1, InetAddress.getLoopbackAddress()
            ) as SSLServerSocket

            // Plain (non-volatile) locals are safe to read after acceptThread.join()
            // below: Thread.join() establishes a happens-before relationship with
            // everything the joined thread did before terminating (Java Memory
            // Model guarantee), so no @Volatile/Atomic wrapper is needed here —
            // and @Volatile cannot legally annotate a local variable anyway.
            var serverSideSocket: SSLSocket? = null
            var handshakeError: Exception? = null
            val acceptThread = Thread({
                try {
                    val s = loopbackServer.accept() as SSLSocket
                    s.startHandshake()
                    serverSideSocket = s
                } catch (e: Exception) {
                    handshakeError = e
                }
            }, "mitm-accept-$hostnameForCert").apply { isDaemon = true; start() }

            loopbackClient = Socket()
            loopbackClient.connect(InetSocketAddress(InetAddress.getLoopbackAddress(), loopbackServer.localPort), 2000)

            val pumpIn = Thread({
                try {
                    val out = loopbackClient.getOutputStream()
                    out.write(peeked.bytes)
                    out.flush()
                    while (!session.uplinkBridge.isEmptyAndClosed()) {
                        val chunk = session.uplinkBridge.take() ?: continue
                        out.write(chunk)
                        out.flush()
                    }
                } catch (e: Exception) {
                    Log.d(TAG, "pumpIn ended for $hostnameForCert: ${e.message}")
                }
            }, "mitm-pumpin-$hostnameForCert").apply { isDaemon = true; start() }

            val pumpOut = Thread({
                val buf = ByteArray(16 * 1024)
                try {
                    val input = loopbackClient.getInputStream()
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        if (n == 0) continue
                        session.sendToApp(buf.copyOf(n))
                    }
                } catch (e: Exception) {
                    Log.d(TAG, "pumpOut ended for $hostnameForCert: ${e.message}")
                }
            }, "mitm-pumpout-$hostnameForCert").apply { isDaemon = true; start() }

            acceptThread.join(HANDSHAKE_TIMEOUT_MS)

            val accepted = serverSideSocket
            if (accepted == null) {
                pinnedHosts.add(hostnameForCert)
                val reason = handshakeError?.message ?: "handshake timed out after ${HANDSHAKE_TIMEOUT_MS}ms"
                logNote(session, appPackage, hostnameForCert, "TLS handshake with generated certificate failed ($reason) — likely certificate pinning. Resetting connection; future connections to this host this run will be relayed raw instead of re-attempted.")
                closeQuietly(loopbackClient, loopbackServer)
                pumpIn.interrupt(); pumpOut.interrupt()
                session.sendReset()
                return
            }

            // Handshake succeeded against the app. Now dial the REAL destination.
            val remoteSocket = SSLSocketFactory.getDefault().createSocket() as SSLSocket
            vpnService.protect(remoteSocket)
            // Explicit getSSLParameters()/setSSLParameters() calls on purpose,
            // not Kotlin's synthetic property syntax: Kotlin's Java-getter-to-
            // property rule does not lowercase a leading acronym like "SSL",
            // so the property form here would be the easy-to-typo
            // `.SSLParameters`, not `.sslParameters`. Spelling it out avoids
            // relying on that rule at all.
            val params = remoteSocket.getSSLParameters()
            params.serverNames = listOf(SNIHostName(hostnameForCert))
            remoteSocket.setSSLParameters(params)
            remoteSocket.connect(InetSocketAddress(session.key.destinationIp, session.key.destinationPort), CONNECT_TIMEOUT_MS)
            remoteSocket.startHandshake()

            relayDecrypted(session, accepted, remoteSocket, appPackage, hostnameForCert)

            closeQuietly(loopbackClient, loopbackServer)
        } catch (e: Exception) {
            Log.w(TAG, "MITM setup failed for $hostnameForCert: ${e.message}")
            closeQuietly(loopbackClient, loopbackServer)
            session.signalUpstreamClosed()
        }
    }

    private data class Peeked(val bytes: ByteArray, val sni: String?)

    private fun peekClientHello(session: TcpSession): Peeked {
        val buffer = ByteArrayOutputStream()
        var sni: String? = null
        val deadline = System.currentTimeMillis() + SNI_PEEK_BUDGET_MS
        while (sni == null && buffer.size() < SNI_PEEK_MAX_BYTES && System.currentTimeMillis() < deadline) {
            if (session.uplinkBridge.isEmptyAndClosed()) break
            val chunk = session.uplinkBridge.take(300L) ?: continue
            buffer.write(chunk)
            sni = TlsClientHelloSniParser.extractSni(buffer.toByteArray(), buffer.size())
        }
        return Peeked(buffer.toByteArray(), sni)
    }

    private fun closeQuietly(vararg closeables: java.io.Closeable?) {
        closeables.forEach { try { it?.close() } catch (e: Exception) { /* ignore */ } }
    }

    private fun relayDecrypted(
        session: TcpSession,
        appSide: SSLSocket,
        remoteSide: SSLSocket,
        appPackage: String?,
        host: String
    ) {
        val pendingRequests = ConcurrentLinkedQueue<Pair<ParsedHttpMessage.Request, Long>>()
        val upBytes = AtomicLong(0)
        val downBytes = AtomicLong(0)

        val requestParser = HttpMessageParser(
            expectResponses = false,
            onMessage = { msg -> pendingRequests.add(Pair(msg as ParsedHttpMessage.Request, System.currentTimeMillis())) },
            onNotHttp = { Log.d(TAG, "non-HTTP data inside TLS to $host") }
        )
        val responseParser = HttpMessageParser(
            expectResponses = true,
            onMessage = { msg ->
                val resp = msg as ParsedHttpMessage.Response
                val pending = pendingRequests.poll()
                logHttpEntry(session, appPackage, host, pending?.first, pending?.second, resp, upBytes.get(), downBytes.get())
            },
            onNotHttp = { Log.d(TAG, "non-HTTP response inside TLS from $host") }
        )

        val downstream = Thread({
            val buf = ByteArray(16 * 1024)
            try {
                val input = remoteSide.inputStream
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    if (n == 0) continue
                    val chunk = buf.copyOf(n)
                    try { appSide.outputStream.write(chunk); appSide.outputStream.flush() } catch (e: Exception) { break }
                    downBytes.addAndGet(n.toLong())
                    responseParser.feed(chunk)
                }
            } catch (e: Exception) {
                Log.d(TAG, "downstream (remote->app) ended for $host: ${e.message}")
            }
            session.signalUpstreamClosed()
        }, "mitm-down-$host")
        downstream.isDaemon = true
        downstream.start()

        val buf = ByteArray(16 * 1024)
        try {
            val input = appSide.inputStream
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                if (n == 0) continue
                val chunk = buf.copyOf(n)
                try { remoteSide.outputStream.write(chunk); remoteSide.outputStream.flush() } catch (e: Exception) { break }
                upBytes.addAndGet(n.toLong())
                requestParser.feed(chunk)
            }
        } catch (e: Exception) {
            Log.d(TAG, "upstream (app->remote) ended for $host: ${e.message}")
        }
        closeQuietly(remoteSide, appSide)
    }

    private fun logHttpEntry(
        session: TcpSession, appPackage: String?, host: String,
        request: ParsedHttpMessage.Request?, requestTime: Long?,
        response: ParsedHttpMessage.Response, upBytes: Long, downBytes: Long
    ) {
        CaptureStore.add(
            CapturedEntry(
                timestampMillis = requestTime ?: System.currentTimeMillis(),
                kind = CapturedEntry.Kind.HTTP,
                appPackage = appPackage,
                protocolLabel = "HTTPS",
                sourceIp = session.key.sourceIp, sourcePort = session.key.sourcePort,
                destinationIp = session.key.destinationIp, destinationPort = session.key.destinationPort,
                host = request?.headers?.get("host") ?: host,
                method = request?.method, path = request?.target,
                statusCode = response.statusCode,
                requestHeaders = request?.headers?.entries?.joinToString("\n") { "${it.key}: ${it.value}" },
                requestBodyPreview = request?.body?.let { PlainHttpRelay.previewBody(it, request.headers) },
                responseHeaders = response.headers.entries.joinToString("\n") { "${it.key}: ${it.value}" },
                responseBodyPreview = PlainHttpRelay.previewBody(response.body, response.headers),
                rawPreview = null,
                byteCountUp = upBytes, byteCountDown = downBytes,
                note = null
            )
        )
    }

    private fun logNote(session: TcpSession, appPackage: String?, host: String, note: String) {
        CaptureStore.add(
            CapturedEntry(
                timestampMillis = System.currentTimeMillis(),
                kind = CapturedEntry.Kind.RAW_TCP,
                appPackage = appPackage,
                protocolLabel = "HTTPS(MITM-FAILED)",
                sourceIp = session.key.sourceIp, sourcePort = session.key.sourcePort,
                destinationIp = session.key.destinationIp, destinationPort = session.key.destinationPort,
                host = host, method = null, path = null, statusCode = null,
                requestHeaders = null, requestBodyPreview = null,
                responseHeaders = null, responseBodyPreview = null,
                rawPreview = null, byteCountUp = 0, byteCountDown = 0,
                note = note
            )
        )
    }
}
