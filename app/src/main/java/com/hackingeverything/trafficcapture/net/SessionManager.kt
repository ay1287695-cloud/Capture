package com.hackingeverything.trafficcapture.net

import android.content.Context
import android.net.VpnService
import com.hackingeverything.trafficcapture.tls.CertificateAuthority
import com.hackingeverything.trafficcapture.util.AppUidResolver
import java.util.concurrent.ConcurrentHashMap

/**
 * Owns the NAT-style session tables keyed by SessionKey (protocol + 4-tuple).
 * All calls into handleIpPacket() happen from the single shared tun-reader
 * thread in CaptureVpnService — this class and the sessions it creates must
 * never block that thread (see TcpSession's doc comment on backpressure).
 */
class SessionManager(
    private val context: Context,
    private val vpnService: VpnService,
    private val tunWriter: TunWriter,
    private val certificateAuthority: CertificateAuthority
) {
    private val tcpSessions = ConcurrentHashMap<SessionKey, TcpSession>()
    private val udpSessions = ConcurrentHashMap<SessionKey, UdpSession>()

    fun handleIpPacket(ip: IpPacket, buffer: ByteArray, length: Int) {
        when (ip.protocol) {
            IpPacket.PROTOCOL_TCP -> handleTcp(ip, buffer, length)
            IpPacket.PROTOCOL_UDP -> handleUdp(ip, buffer, length)
            else -> { /* e.g. ICMP — not relayed or logged in this version */ }
        }
    }

    private fun handleTcp(ip: IpPacket, buffer: ByteArray, length: Int) {
        val tcp = TcpPacket.parse(buffer, ip.payloadOffset, length - ip.payloadOffset) ?: return
        val key = SessionKey(IpPacket.PROTOCOL_TCP, ip.sourceHost, tcp.sourcePort, ip.destinationHost, tcp.destinationPort)

        tcpSessions[key]?.let { it.onPacket(tcp); return }

        if (tcp.flagSyn && !tcp.flagAck) {
            val appPackage = AppUidResolver.resolve(
                context, AppUidResolver.IPPROTO_TCP,
                ip.sourceHost, tcp.sourcePort, ip.destinationHost, tcp.destinationPort
            )
            val session = TcpSession(key, tunWriter, vpnService, certificateAuthority, appPackage) { k -> tcpSessions.remove(k) }
            tcpSessions[key] = session
            session.start(tcp)
        }
        // else: a non-SYN packet for a connection we don't know about — most
        // likely this process (and its session table) restarted mid-connection.
        // We cannot resurrect TCP state we never had; the app will time out
        // and reconnect. Nothing to do here.
    }

    private fun handleUdp(ip: IpPacket, buffer: ByteArray, length: Int) {
        val udp = UdpPacket.parse(buffer, ip.payloadOffset, length - ip.payloadOffset) ?: return
        val key = SessionKey(IpPacket.PROTOCOL_UDP, ip.sourceHost, udp.sourcePort, ip.destinationHost, udp.destinationPort)
        val session = udpSessions.getOrPut(key) {
            val appPackage = AppUidResolver.resolve(
                context, AppUidResolver.IPPROTO_UDP,
                ip.sourceHost, udp.sourcePort, ip.destinationHost, udp.destinationPort
            )
            UdpSession(key, tunWriter, vpnService, appPackage) { k -> udpSessions.remove(k) }.also { it.start() }
        }
        session.onDatagram(udp.payload)
    }

    fun shutdown() {
        tcpSessions.values.toList().forEach { it.sendReset() }
        tcpSessions.clear()
        udpSessions.values.toList().forEach { it.close() }
        udpSessions.clear()
    }
}
