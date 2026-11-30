package io.github.mizulabs.suimon.vpn.forwarder

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import android.system.OsConstants
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

/**
 * Resolves the owning app UID/packages of an outgoing IPv4 TCP/UDP packet on Android 10+ (API 29+)
 * so per-app blocking works seamlessly even inside Lockdown-Safe Full-Tunnel mode.
 */
class UidResolver(context: Context) {

    private val connectivityManager = context.getSystemService(ConnectivityManager::class.java)
    private val packageManager = context.packageManager
    private val uidPackagesCache = ConcurrentHashMap<Int, Set<String>>()

    fun isPacketFromBlockedApp(
        protocol: Int,
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        blockedPackages: Set<String>,
    ): Boolean {
        if (blockedPackages.isEmpty()) return false
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return false
        val cm = connectivityManager ?: return false

        val osProto = when (protocol) {
            Ipv4PacketUtils.PROTOCOL_TCP -> OsConstants.IPPROTO_TCP
            Ipv4PacketUtils.PROTOCOL_UDP -> OsConstants.IPPROTO_UDP
            else -> return false
        }

        val uid = runCatching {
            val local = InetSocketAddress(Ipv4PacketUtils.ipBytesToInetAddress(srcIp), srcPort)
            val remote = InetSocketAddress(Ipv4PacketUtils.ipBytesToInetAddress(dstIp), dstPort)
            cm.getConnectionOwnerUid(osProto, local, remote)
        }.getOrDefault(Process.INVALID_UID)

        if (uid == Process.INVALID_UID || uid < 0) return false
        val packages = uidPackagesCache.computeIfAbsent(uid) { key ->
            runCatching { packageManager.getPackagesForUid(key)?.toSet().orEmpty() }.getOrDefault(emptySet())
        }
        return packages.any { it in blockedPackages }
    }

    fun clearCache() {
        uidPackagesCache.clear()
    }
}
