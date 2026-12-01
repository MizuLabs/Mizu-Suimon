package io.github.mizulabs.suimon.vpn

import android.os.SystemClock

/**
 * Lightweight, low-allocation per-target Token Bucket rate limiter for outbound TCP RST packets.
 *
 * Prevents CPU wake-up storms when blocked apps (e.g., social media clients) aggressively
 * retry TCP connections in a tight loop: allows up to [maxBurst] resets (default 3) refilling
 * at [tokensPerSecond] (default 2/sec) per `(dstIpHash, dstPort)` target, silently dropping
 * excess packets with zero packet construction or heap allocation.
 */
class TcpRstRateLimiter(
    private val maxBurst: Double = 3.0,
    private val tokensPerSecond: Double = 2.0,
    private val maxTrackedTargets: Int = 256,
    private val clockMs: () -> Long = { SystemClock.elapsedRealtime() },
) {
    private class Bucket(
        var tokens: Double,
        var lastRefillMs: Long,
    )

    private val buckets = HashMap<Long, Bucket>(64)

    /**
     * Checks if a TCP RST may be emitted for the raw IPv4/IPv6 packet in [buffer].
     * Extracts `(dstIpHash, dstPort)` directly from header bytes without allocating arrays.
     */
    @Synchronized
    fun allowPacket(buffer: ByteArray, length: Int): Boolean {
        val targetKey = extractTargetKey(buffer, length) ?: return false
        return allowKey(targetKey)
    }

    /**
     * Checks if a TCP RST may be emitted for an IPv4 `(dstIpInt, dstPort)` pair.
     */
    @Synchronized
    fun allowIpv4Target(dstIpInt: Int, dstPort: Int): Boolean {
        val key = (dstIpInt.toLong() shl 16) or (dstPort.toLong() and 0xFFFFL)
        return allowKey(key)
    }

    @Synchronized
    fun clear() {
        buckets.clear()
    }

    private fun allowKey(key: Long): Boolean {
        val now = clockMs()
        var bucket = buckets[key]
        if (bucket == null) {
            if (buckets.size >= maxTrackedTargets) {
                evictStaleBuckets(now)
            }
            bucket = Bucket(tokens = maxBurst - 1.0, lastRefillMs = now)
            buckets[key] = bucket
            return true
        }

        val elapsedMs = (now - bucket.lastRefillMs).coerceAtLeast(0L)
        if (elapsedMs > 0L) {
            val refill = (elapsedMs / 1_000.0) * tokensPerSecond
            bucket.tokens = (bucket.tokens + refill).coerceAtMost(maxBurst)
            bucket.lastRefillMs = now
        }

        return if (bucket.tokens >= 1.0) {
            bucket.tokens -= 1.0
            true
        } else {
            false
        }
    }

    private fun evictStaleBuckets(nowMs: Long) {
        val cutoff = nowMs - STALE_BUCKET_MS
        val iter = buckets.entries.iterator()
        while (iter.hasNext()) {
            if (iter.next().value.lastRefillMs < cutoff) {
                iter.remove()
            }
        }
        if (buckets.size >= maxTrackedTargets) {
            buckets.clear()
        }
    }

    private fun extractTargetKey(buffer: ByteArray, length: Int): Long? {
        if (length < 40) return null
        val version = (buffer[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> {
                val ihl = (buffer[0].toInt() and 0x0F) * 4
                if (ihl < 20 || length < ihl + 4) return null
                val dstIpInt = ((buffer[16].toInt() and 0xFF) shl 24) or
                    ((buffer[17].toInt() and 0xFF) shl 16) or
                    ((buffer[18].toInt() and 0xFF) shl 8) or
                    (buffer[19].toInt() and 0xFF)
                val dstPort = ((buffer[ihl + 2].toInt() and 0xFF) shl 8) or (buffer[ihl + 3].toInt() and 0xFF)
                (dstIpInt.toLong() shl 16) or (dstPort.toLong() and 0xFFFFL)
            }

            6 -> {
                if (length < 44) return null
                var hash = 0
                for (i in 24 until 40) {
                    hash = 31 * hash + (buffer[i].toInt() and 0xFF)
                }
                val dstPort = ((buffer[42].toInt() and 0xFF) shl 8) or (buffer[43].toInt() and 0xFF)
                (hash.toLong() shl 16) or (dstPort.toLong() and 0xFFFFL)
            }

            else -> null
        }
    }

    companion object {
        private const val STALE_BUCKET_MS = 30_000L
    }
}
