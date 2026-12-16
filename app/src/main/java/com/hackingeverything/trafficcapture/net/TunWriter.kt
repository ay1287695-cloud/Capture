package com.hackingeverything.trafficcapture.net

import android.util.Log
import java.io.FileOutputStream
import java.io.IOException

/**
 * Every TcpSession and UdpSession writes its reply packets back into the
 * SAME tun file descriptor. FileOutputStream.write() is not guaranteed
 * atomic across concurrent callers, and interleaved partial writes would
 * corrupt packets on the wire, so all writes go through this one
 * synchronized choke point.
 */
class TunWriter(private val output: FileOutputStream) {

    @Synchronized
    fun write(packet: ByteArray) {
        try {
            output.write(packet)
        } catch (e: IOException) {
            // Most commonly: the VPN interface was torn down (user pressed
            // Stop) while a session thread was still trying to flush a
            // reply. Not a bug — just means this packet is dropped.
            Log.d(TAG, "tun write failed (interface likely closing): ${e.message}")
        }
    }

    companion object {
        private const val TAG = "TunWriter"
    }
}
