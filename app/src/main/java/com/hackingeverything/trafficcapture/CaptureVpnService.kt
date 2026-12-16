package com.hackingeverything.trafficcapture

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import com.hackingeverything.trafficcapture.data.CaptureStore
import com.hackingeverything.trafficcapture.data.JsonExporter
import com.hackingeverything.trafficcapture.net.IpPacket
import com.hackingeverything.trafficcapture.net.SessionManager
import com.hackingeverything.trafficcapture.net.TunWriter
import com.hackingeverything.trafficcapture.tls.CertificateAuthority
import java.io.FileInputStream
import java.io.FileOutputStream

/**
 * Owns the tun interface and the single shared packet-reader thread.
 * Controlled purely via explicit Intent actions (ACTION_START / ACTION_STOP)
 * from MainActivity — there is no bound-service IPC, because every piece of
 * state the UI needs (captured entries, pause flag) already lives in the
 * process-wide CaptureStore singleton, which both this service and
 * MainActivity access directly in the same process.
 */
class CaptureVpnService : VpnService() {

    private var tunInterface: ParcelFileDescriptor? = null
    private var sessionManager: SessionManager? = null
    private var certificateAuthority: CertificateAuthority? = null
    private var readerThread: Thread? = null

    @Volatile
    private var running = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopCapture()
                stopSelf()
            }
            else -> startCapture()
        }
        return START_NOT_STICKY
    }

    private fun startCapture() {
        if (running) return

        startForeground(NOTIFICATION_ID, buildNotification())

        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .addAddress(TUN_ADDRESS, 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("8.8.8.8")
            .addDnsServer("1.1.1.1")
            .setMtu(MTU)
            .setBlocking(true)

        try {
            builder.addDisallowedApplication(packageName)
        } catch (e: Exception) {
            Log.w(TAG, "could not exclude our own package from the VPN: ${e.message}")
        }

        val established = try {
            builder.establish()
        } catch (e: Exception) {
            Log.e(TAG, "establish() failed: ${e.message}")
            null
        }

        if (established == null) {
            Log.e(TAG, "VPN interface could not be established (permission not granted?)")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        tunInterface = established
        running = true

        certificateAuthority = CertificateAuthority(this)
        val tunWriter = TunWriter(FileOutputStream(established.fileDescriptor))
        sessionManager = SessionManager(this, this, tunWriter, certificateAuthority!!)

        CaptureStore.startSession(JsonExporter.newSessionFile(this))

        readerThread = Thread({ readLoop(established) }, "tun-reader").apply {
            isDaemon = true
            start()
        }
    }

    private fun readLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        // 32KB covers our 1500-byte MTU many times over; generous on
        // purpose so a handful of back-to-back small packets never force
        // more read() syscalls than necessary.
        val buffer = ByteArray(32 * 1024)
        while (running) {
            val length = try {
                input.read(buffer)
            } catch (e: Exception) {
                if (running) Log.w(TAG, "tun read failed: ${e.message}")
                break
            }
            if (length <= 0) continue
            val ip = IpPacket.parse(buffer, length) ?: continue // non-IPv4 (e.g. IPv6) — see IpPacket limitations
            try {
                sessionManager?.handleIpPacket(ip, buffer, length)
            } catch (e: Exception) {
                Log.w(TAG, "error handling packet from ${ip.sourceHost} to ${ip.destinationHost}: ${e.message}")
            }
        }
    }

    private fun stopCapture() {
        if (!running) return
        running = false
        sessionManager?.shutdown()
        sessionManager = null
        CaptureStore.stopSession()
        try {
            tunInterface?.close()
        } catch (e: Exception) {
            Log.w(TAG, "error closing tun interface: ${e.message}")
        }
        tunInterface = null
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onRevoke() {
        // user revoked VPN permission from system settings while we were running
        stopCapture()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopCapture()
        super.onDestroy()
    }

    private fun buildNotification(): Notification {
        val manager = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(CHANNEL_ID, getString(R.string.notification_channel_name), NotificationManager.IMPORTANCE_LOW)
        manager.createNotificationChannel(channel)

        val contentIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(getString(R.string.notification_text))
            // Using the launcher icon directly as the status-bar icon is a
            // cosmetic shortcut (a proper status-bar icon should be a flat
            // white silhouette, not the colourful adaptive launcher icon) —
            // noted rather than hidden; swap in a dedicated drawable if you
            // want a cleaner notification tray appearance.
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentIntent(contentIntent)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val ACTION_START = "com.hackingeverything.trafficcapture.action.START"
        const val ACTION_STOP = "com.hackingeverything.trafficcapture.action.STOP"

        private const val TAG = "CaptureVpnService"
        private const val TUN_ADDRESS = "10.0.0.2"
        private const val MTU = 1500
        private const val NOTIFICATION_ID = 42
        private const val CHANNEL_ID = "capture_channel"
    }
}
