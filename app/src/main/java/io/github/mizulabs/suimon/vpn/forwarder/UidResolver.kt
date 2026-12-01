package io.github.mizulabs.suimon.vpn.forwarder

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import android.os.SystemClock
import android.system.OsConstants
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

/**
 * Resolves the owning app UID/packages of an outgoing IPv4 TCP/UDP packet on Android 10+ (API 29+)
 * with a short-lived flow verdict cache to avoid hammering Binder IPC on repeated packets.
 */
class UidResolver(context: Context) {

    private data class FlowCacheEntry(
        val blocked: Boolean,
        val expiresAtMs: Long,
    )

    private val connectivityManager = context.getSystemService(ConnectivityManager::class.java)
    private val packageManager = context.packageManager
    private val uidPackagesCache = ConcurrentHashMap<Int, Set<String>>()
    private val flowVerdictCache = ConcurrentHashMap<Long, FlowCacheEntry>()

    fun isPacketFromBlockedApp(
        protocol: Int,
        buffer: ByteArray,
        srcPort: Int,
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

        val dstIpInt = Ipv4PacketUtils.readInt32(buffer, 16)
        val flowKey = (protocol.toLong() shl 48) or
            ((srcPort.toLong() and 0xFFFFL) shl 32) or
            ((dstPort.toLong() and 0xFFFFL) shl 16) or
            (dstIpInt.toLong() and 0xFFFFL)

        val now = SystemClock.elapsedRealtime()
        val cached = flowVerdictCache[flowKey]
        if (cached != null && now < cached.expiresAtMs) {
            return cached.blocked
        }

        val srcIp = buffer.copyOfRange(12, 16)
        val dstIp = buffer.copyOfRange(16, 20)
        val uid = runCatching {
            val local = InetSocketAddress(Ipv4PacketUtils.ipBytesToInetAddress(srcIp), srcPort)
            val remote = InetSocketAddress(Ipv4PacketUtils.ipBytesToInetAddress(dstIp), dstPort)
            cm.getConnectionOwnerUid(osProto, local, remote)
        }.getOrDefault(Process.INVALID_UID)

        if (uid == Process.INVALID_UID || uid < 0) return false
        val packages = uidPackagesCache.computeIfAbsent(uid) { key ->
            runCatching { packageManager.getPackagesForUid(key)?.toSet().orEmpty() }.getOrDefault(emptySet())
        }
        val blocked = packages.any { it in blockedPackages }

        if (flowVerdictCache.size >= MAX_FLOW_CACHE) {
            flowVerdictCache.entries.removeIf { it.value.expiresAtMs <= now }
            if (flowVerdictCache.size >= MAX_FLOW_CACHE) {
                flowVerdictCache.clear()
            }
        }
        flowVerdictCache[flowKey] = FlowCacheEntry(blocked = blocked, expiresAtMs = now + FLOW_CACHE_TTL_MS)
        return blocked
    }

    fun clearCache() {
        uidPackagesCache.clear()
        flowVerdictCache.clear()
    }

    companion object {
        private const val FLOW_CACHE_TTL_MS = 10_000L
        private const val MAX_FLOW_CACHE = 512
    }
}
