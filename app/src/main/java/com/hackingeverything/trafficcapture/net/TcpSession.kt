package com.hackingeverything.trafficcapture.net

import android.net.VpnService
import android.util.Log
import com.hackingeverything.trafficcapture.tls.CertificateAuthority
import java.net.InetAddress
import java.security.SecureRandom

/**
 * One TCP connection as seen from the app's point of view. This class
 * speaks just enough of RFC 793 to be a believable TCP server to the app
 * (SYN/SYN-ACK/ACK, data+ACK, FIN/ACK, RST) over the tun device; it never
 * talks to the real internet itself — that is delegated to a relay
 * (PlainHttpRelay / MitmTlsBridge / RawPassthroughRelay, chosen by
 * destination port in startRelay()) connected to this session only
 * through uplinkBridge (app -> relay) and sendToApp()/signalUpstreamClosed()
 * (relay -> app).
 *
 * WHY NO RETRANSMISSION LOGIC: the "network" between the app and this
 * class is entirely local (app -> kernel routing -> our tun fd read, and
 * back), not a real link with loss. As long as we read/write the tun fd
 * promptly there is no packet loss to recover from on this side. The one
 * real flow-control concern — a slow relay/MITM worker — is handled by
 * withholding the ACK when uplinkBridge is full (see onPacket), which
 * makes the app's own TCP stack back off exactly like it would against a
 * slow real server. If you see stalls or RSTs from the game client in
 * practice, THIS assumption is the first thing to re-examine.
 */
class TcpSession(
    val key: SessionKey,
    private val tunWriter: TunWriter,
    private val vpnService: VpnService,
    private val certificateAuthority: CertificateAuthority,
    private val appPackage: String?,
    private val onFullyClosed: (SessionKey) -> Unit
) {
    enum class State { SYN_RECEIVED, ESTABLISHED, FIN_WAIT, CLOSED }

    @Volatile
    var state: State = State.SYN_RECEIVED
        private set

    val uplinkBridge = ByteQueueBridge()

    private val appIp = InetAddress.getByName(key.sourceIp).address
    private val remoteIp = InetAddress.getByName(key.destinationIp).address

    // ourSeq = next sequence number WE will use (bytes we send to the app).
    // appNextSeqExpected = next sequence number we expect FROM the app (= our ACK number).
    private var ourSeq: Long = 0
    private var appNextSeqExpected: Long = 0

    @Volatile private var appFinReceived = false
    @Volatile private var upstreamFinished = false
    @Volatile private var relayThread: Thread? = null

    fun start(initialSyn: TcpPacket) {
        appNextSeqExpected = u32(initialSyn.sequenceNumber + 1)
        ourSeq = randomIsn()
        sendControl(TcpPacket.FLAG_SYN or TcpPacket.FLAG_ACK, ourSeq, appNextSeqExpected)
        ourSeq = u32(ourSeq + 1)
    }

    /** Called from the single shared tun-reader thread — must never block. */
    fun onPacket(tcp: TcpPacket) {
        if (tcp.flagRst) {
            teardown()
            return
        }
        when (state) {
            State.SYN_RECEIVED -> {
                if (tcp.flagSyn && !tcp.flagAck) {
                    // retransmitted SYN before our SYN-ACK was acked yet — resend it
                    sendControl(TcpPacket.FLAG_SYN or TcpPacket.FLAG_ACK, u32(ourSeq - 1), appNextSeqExpected)
                } else if (tcp.flagAck) {
                    state = State.ESTABLISHED
                    startRelay()
                    if (tcp.payload.isNotEmpty()) handleEstablishedData(tcp)
                }
            }
            State.ESTABLISHED -> {
                if (tcp.payload.isNotEmpty()) handleEstablishedData(tcp)
                if (tcp.flagFin) handleFin()
            }
            State.FIN_WAIT -> {
                if (tcp.flagAck) finalizeClose()
            }
            State.CLOSED -> { /* ignore stray packets after close */ }
        }
    }

    private fun handleEstablishedData(tcp: TcpPacket) {
        if (tcp.sequenceNumber == appNextSeqExpected) {
            if (uplinkBridge.offerNonBlocking(tcp.payload)) {
                appNextSeqExpected = u32(appNextSeqExpected + tcp.payload.size)
                sendControl(TcpPacket.FLAG_ACK, ourSeq, appNextSeqExpected)
            } else {
                // Backpressure: withhold the ACK. The app's TCP stack will
                // retransmit this segment after its own RTO, by which time
                // the relay worker has hopefully drained the queue.
                Log.w(TAG, "uplink full for $key — withholding ACK (backpressure)")
            }
        } else {
            // Out-of-order or duplicate — re-ACK what we actually have, don't consume.
            sendControl(TcpPacket.FLAG_ACK, ourSeq, appNextSeqExpected)
        }
    }

    private fun handleFin() {
        appNextSeqExpected = u32(appNextSeqExpected + 1)
        sendControl(TcpPacket.FLAG_ACK, ourSeq, appNextSeqExpected)
        appFinReceived = true
        uplinkBridge.close()
        maybeFinalizeAfterBothSidesDone()
    }

    /** Called by the relay thread with plaintext (or raw, if not HTTP) bytes to deliver to the app. */
    fun sendToApp(data: ByteArray) {
        var offset = 0
        while (offset < data.size) {
            val chunkSize = minOf(MAX_SEGMENT_BYTES, data.size - offset)
            val chunk = data.copyOfRange(offset, offset + chunkSize)
            sendControl(TcpPacket.FLAG_PSH or TcpPacket.FLAG_ACK, ourSeq, appNextSeqExpected, chunk)
            ourSeq = u32(ourSeq + chunkSize)
            offset += chunkSize
        }
    }

    /**
     * Sends a TCP RST to the app and tears this session down immediately.
     * Used by MitmTlsBridge when our generated certificate was rejected
     * (pinning): dropping the connection lets the app's own retry logic
     * reconnect fresh, at which point MitmTlsBridge will have remembered
     * this host and skip straight to an undecrypted relay instead of
     * repeating a doomed handshake.
     */
    fun sendReset() {
        sendControl(TcpPacket.FLAG_RST, ourSeq, appNextSeqExpected)
        if (state != State.CLOSED) {
            state = State.CLOSED
            uplinkBridge.close()
            onFullyClosed(key)
        }
    }

    /** Called by the relay thread once the real/loopback upstream has hit EOF. */
    fun signalUpstreamClosed() {
        upstreamFinished = true
        if (state == State.ESTABLISHED) {
            sendControl(TcpPacket.FLAG_FIN or TcpPacket.FLAG_ACK, ourSeq, appNextSeqExpected)
            ourSeq = u32(ourSeq + 1)
            state = State.FIN_WAIT
        }
        maybeFinalizeAfterBothSidesDone()
    }

    private fun maybeFinalizeAfterBothSidesDone() {
        if (appFinReceived && upstreamFinished && state != State.CLOSED) {
            finalizeClose()
        }
    }

    private fun finalizeClose() {
        if (state == State.CLOSED) return
        state = State.CLOSED
        uplinkBridge.close()
        onFullyClosed(key)
    }

    private fun teardown() {
        if (state == State.CLOSED) return
        state = State.CLOSED
        uplinkBridge.close()
        relayThread?.interrupt()
        onFullyClosed(key)
    }

    private fun startRelay() {
        val thread = Thread({
            try {
                when (key.destinationPort) {
                    443, 8443 -> com.hackingeverything.trafficcapture.tls.MitmTlsBridge.relay(
                        this, vpnService, certificateAuthority, appPackage
                    )
                    80 -> PlainHttpRelay.relay(this, vpnService, appPackage)
                    else -> RawPassthroughRelay.relay(this, vpnService, appPackage)
                }
            } catch (e: Throwable) {
                Log.w(TAG, "relay for $key ended: ${e.message}")
                signalUpstreamClosed()
            }
        }, "relay-${key.destinationIp}:${key.destinationPort}")
        relayThread = thread
        thread.isDaemon = true
        thread.start()
    }

    private fun sendControl(flags: Int, seq: Long, ack: Long, payload: ByteArray = EMPTY) {
        val segment = TcpPacket.build(
            srcIp = remoteIp, dstIp = appIp,
            srcPort = key.destinationPort, dstPort = key.sourcePort,
            seq = seq, ack = ack, flags = flags, window = 65535,
            payload = payload
        )
        val ipHeader = IpPacket.buildHeader(remoteIp, appIp, IpPacket.PROTOCOL_TCP, segment.size)
        tunWriter.write(ipHeader + segment)
    }

    private fun u32(v: Long): Long = v and 0xFFFFFFFFL

    private fun randomIsn(): Long = u32(SECURE_RANDOM.nextInt().toLong())

    companion object {
        private const val TAG = "TcpSession"
        private const val MAX_SEGMENT_BYTES = 1400
        private val EMPTY = ByteArray(0)
        private val SECURE_RANDOM = SecureRandom()
    }
}
