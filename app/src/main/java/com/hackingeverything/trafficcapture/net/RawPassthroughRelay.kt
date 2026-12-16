package com.hackingeverything.trafficcapture.net

import android.net.VpnService
import com.hackingeverything.trafficcapture.data.CaptureStore
import com.hackingeverything.trafficcapture.data.CapturedEntry
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicLong

/**
 * For TCP connections on ports we don't special-case (i.e. not 80/443/8443):
 * relay every byte unconditionally in both directions and log only a hex
 * preview of the first bytes seen in each direction plus the final byte
 * counts. This is deliberately NOT a protocol decoder — if the game speaks
 * a custom binary protocol over its own port, that's exactly the kind of
 * thing you'd use ReClass/Wireshark-style manual analysis on the exported
 * .jsonl entries for, which is why the raw bytes are preserved at all
 * (base16 preview here; full bytes are not currently persisted beyond the
 * preview length — see PREVIEW_BYTES — extend this if you need full dumps).
 */
object RawPassthroughRelay {

    private const val CONNECT_TIMEOUT_MS = 8000
    private const val PREVIEW_BYTES = 512

    fun relay(session: TcpSession, vpnService: VpnService, appPackage: String?) {
        relayInternal(session, vpnService, appPackage, ByteArray(0))
    }

    /**
     * Same as relay(), but writes [alreadyConsumedBytes] to the fresh real
     * socket before pumping anything further from session.uplinkBridge.
     * Used by MitmTlsBridge when it has already pulled the ClientHello (or
     * more) out of uplinkBridge while peeking the SNI / probing for a known
     * cert-pinned host, and must not let those bytes be lost when it falls
     * back to an undecrypted raw relay for that connection.
     */
    fun relayWithPrefix(session: TcpSession, vpnService: VpnService, appPackage: String?, alreadyConsumedBytes: ByteArray) {
        relayInternal(session, vpnService, appPackage, alreadyConsumedBytes)
    }

    private fun relayInternal(session: TcpSession, vpnService: VpnService, appPackage: String?, prefix: ByteArray) {
        val socket = Socket()
        vpnService.protect(socket)
        socket.connect(InetSocketAddress(session.key.destinationIp, session.key.destinationPort), CONNECT_TIMEOUT_MS)

        val upBytes = AtomicLong(0)
        val downBytes = AtomicLong(0)
        val firstUpPreview = StringBuilder()
        val firstDownPreview = StringBuilder()
        val startTime = System.currentTimeMillis()

        if (prefix.isNotEmpty()) {
            socket.getOutputStream().write(prefix)
            socket.getOutputStream().flush()
            appendHex(firstUpPreview, prefix, prefix.size)
            upBytes.addAndGet(prefix.size.toLong())
        }

        val downstreamThread = Thread({
            val buf = ByteArray(16 * 1024)
            val input = socket.getInputStream()
            while (true) {
                val n = try { input.read(buf) } catch (e: Exception) { -1 }
                if (n < 0) break
                if (n == 0) continue
                session.sendToApp(buf.copyOf(n))
                synchronized(firstDownPreview) {
                    if (firstDownPreview.isEmpty()) appendHex(firstDownPreview, buf, n)
                }
                downBytes.addAndGet(n.toLong())
            }
            session.signalUpstreamClosed()
            logEntry(session, appPackage, startTime, upBytes.get(), downBytes.get(), firstUpPreview.toString(), firstDownPreview.toString())
        }, "raw-down-${session.key.destinationPort}")
        downstreamThread.isDaemon = true
        downstreamThread.start()

        val output = socket.getOutputStream()
        while (!session.uplinkBridge.isEmptyAndClosed()) {
            val chunk = session.uplinkBridge.take() ?: continue
            try {
                output.write(chunk)
                output.flush()
            } catch (e: Exception) {
                break
            }
            synchronized(firstUpPreview) {
                if (firstUpPreview.isEmpty()) appendHex(firstUpPreview, chunk, chunk.size)
            }
            upBytes.addAndGet(chunk.size.toLong())
        }
        try { socket.close() } catch (e: Exception) { /* closing */ }
    }

    private fun appendHex(sb: StringBuilder, buf: ByteArray, n: Int) {
        val limit = minOf(n, PREVIEW_BYTES)
        for (i in 0 until limit) sb.append("%02x ".format(buf[i]))
        if (n > PREVIEW_BYTES) sb.append("…")
    }

    private fun logEntry(
        session: TcpSession, appPackage: String?, startTime: Long,
        upBytes: Long, downBytes: Long, upPreview: String, downPreview: String
    ) {
        CaptureStore.add(
            CapturedEntry(
                timestampMillis = startTime,
                kind = CapturedEntry.Kind.RAW_TCP,
                appPackage = appPackage,
                protocolLabel = "TCP",
                sourceIp = session.key.sourceIp, sourcePort = session.key.sourcePort,
                destinationIp = session.key.destinationIp, destinationPort = session.key.destinationPort,
                host = session.key.destinationIp,
                method = null, path = null, statusCode = null,
                requestHeaders = null, requestBodyPreview = null,
                responseHeaders = null, responseBodyPreview = null,
                rawPreview = "up: $upPreview\ndown: $downPreview",
                byteCountUp = upBytes, byteCountDown = downBytes,
                note = "non-HTTP TCP connection, raw preview only (first $PREVIEW_BYTES bytes/direction)"
            )
        )
    }
}
