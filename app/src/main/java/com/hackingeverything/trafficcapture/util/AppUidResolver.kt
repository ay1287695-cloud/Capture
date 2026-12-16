package com.hackingeverything.trafficcapture.util

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import java.net.InetSocketAddress

/**
 * Best-effort "which app made this connection" lookup, purely for labeling
 * captured entries in the UI/export — never used for any access-control
 * decision.
 *
 * Uses ConnectivityManager.getConnectionOwnerUid(), available since API 29,
 * which asks the kernel's own connection-tracking table who owns a given
 * local (protocol, localAddress:localPort, remoteAddress:remotePort) tuple.
 * On API 26–28 (this project's minSdk) this always returns "unknown" —
 * stated here rather than silently guessing a package name.
 */
object AppUidResolver {

    fun resolve(
        context: Context,
        protocol: Int, // OsConstants.IPPROTO_TCP or IPPROTO_UDP
        localIp: String, localPort: Int,
        remoteIp: String, remotePort: Int
    ): String? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val uid = cm.getConnectionOwnerUid(
                protocol,
                InetSocketAddress(localIp, localPort),
                InetSocketAddress(remoteIp, remotePort)
            )
            if (uid <= 0) return null
            context.packageManager.getPackagesForUid(uid)?.firstOrNull()
        } catch (e: Exception) {
            null
        }
    }

    const val IPPROTO_TCP = 6
    const val IPPROTO_UDP = 17
}
