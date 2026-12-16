package com.hackingeverything.trafficcapture.net

import android.net.VpnService
import android.util.Log
import com.hackingeverything.trafficcapture.data.CaptureStore
import com.hackingeverything.trafficcapture.data.CapturedEntry
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicLong

/**
 * A lightweight NAT entry for one UDP "flow" (UDP has no real connection,
 * so this is really just a src/dst port pair with an idle timeout).
 * Real traffic is forwarded through a protected DatagramSocket so any
 * UDP-based gameplay keeps working; see UdpPacket's doc comment for why
 * payload bytes are logged as a size/flow summary rather than decoded.
 */
class UdpSession(
    val key: SessionKey,
    private val tunWriter: TunWriter,
    private val vpnService: VpnService,
    private val appPackage: String?,
    private val onIdleClosed: (SessionKey) -> Unit
) {
    private var socket: DatagramSocket? = null
    private val appAddress = InetAddress.getByName(key.sourceIp)
    private val remoteIpBytes = InetAddress.getByName(key.destinationIp).address
    private val remoteSocketAddress = InetSocketAddress(InetAddress.getByName(key.destinationIp), key.destinationPort)
    private val upBytes = AtomicLong(0)
    private val downBytes = AtomicLong(0)

    @Volatile private var lastActivity = System.currentTimeMillis()
    @Volatile private var closed = false

    fun start() {
        val s = DatagramSocket()
        vpnService.protect(s)
        s.soTimeout = IDLE_CHECK_INTERVAL_MS
        socket = s

        val reader = Thread({
            val buf = ByteArray(64 * 1024)
            while (!closed) {
                try {
                    val packet = DatagramPacket(buf, buf.size)
                    s.receive(packet)
                    lastActivity = System.currentTimeMillis()
                    downBytes.addAndGet(packet.length.toLong())
                    val payload = packet.data.copyOf(packet.length)
                    val udpSegment = UdpPacket.build(key.destinationPort, key.sourcePort, payload)
                    val ipHeader = IpPacket.buildHeader(remoteIpBytes, appAddress.address, IpPacket.PROTOCOL_UDP, udpSegment.size)
                    tunWriter.write(ipHeader + udpSegment)
                } catch (e: SocketTimeoutException) {
                    if (System.currentTimeMillis() - lastActivity > IDLE_TIMEOUT_MS) close()
                } catch (e: Exception) {
                    close()
                }
            }
            logSummary()
        }, "udp-${key.destinationPort}")
        reader.isDaemon = true
        reader.start()
    }

    fun onDatagram(payload: ByteArray) {
        lastActivity = System.currentTimeMillis()
        upBytes.addAndGet(payload.size.toLong())
        try {
            socket?.send(DatagramPacket(payload, payload.size, remoteSocketAddress))
        } catch (e: Exception) {
            Log.d(TAG, "udp send failed for $key: ${e.message}")
        }
    }

    fun close() {
        if (closed) return
        closed = true
        try { socket?.close() } catch (e: Exception) { /* ignore */ }
        onIdleClosed(key)
    }

    private fun logSummary() {
        CaptureStore.add(
            CapturedEntry(
                timestampMillis = lastActivity,
                kind = CapturedEntry.Kind.RAW_UDP,
                appPackage = appPackage,
                protocolLabel = "UDP",
                sourceIp = key.sourceIp, sourcePort = key.sourcePort,
                destinationIp = key.destinationIp, destinationPort = key.destinationPort,
                host = key.destinationIp, method = null, path = null, statusCode = null,
                requestHeaders = null, requestBodyPreview = null,
                responseHeaders = null, responseBodyPreview = null,
                rawPreview = null,
                byteCountUp = upBytes.get(), byteCountDown = downBytes.get(),
                note = "UDP flow summary — payloads relayed but not decoded (see UdpPacket limitations re: QUIC)"
            )
        )
    }

    companion object {
        private const val TAG = "UdpSession"
        private const val IDLE_TIMEOUT_MS = 30_000L
        private const val IDLE_CHECK_INTERVAL_MS = 5_000
    }
}
