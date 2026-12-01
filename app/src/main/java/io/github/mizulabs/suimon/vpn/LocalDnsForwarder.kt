package io.github.mizulabs.suimon.vpn

import android.os.SystemClock
import android.util.Log
import io.github.mizulabs.suimon.data.SuimonPreferences
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedDeque
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Multi-transport upstream DNS forwarder (DoH Keep-Alive over TLS 443 -> UDP 53 -> DoT 853)
 * with in-flight query deduplication, TLS Keep-Alive socket pooling (~25ms per query), and
 * a 5-minute 1024-entry RAM cache.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class LocalDnsForwarder(
    private val protectAndBindUdp: (DatagramSocket) -> Boolean,
    private val protectAndBindTcp: (Socket) -> Boolean,
    private val primaryDns: String,
    private val secondaryDns: String,
    private val dohHost: String = "",
    private val dohPath: String = "/dns-query",
    private val reaperScope: CoroutineScope? = null,
    private val dnsDispatcher: CoroutineDispatcher = Dispatchers.IO.limitedParallelism(8),
) {
    private data class CacheKey(val qname: String, val qtype: Int)
    private data class CacheEntry(val responseTemplate: ByteArray, val expiresAtMs: Long)
    private class PooledDohConn(
        val serverIp: String,
        val rawSocket: Socket,
        val sslSocket: SSLSocket,
        val input: BufferedInputStream,
        @Volatile var lastUsedMs: Long = SystemClock.elapsedRealtime(),
    ) {
        fun closeQuietly() {
            runCatching { sslSocket.close() }
            runCatching { rawSocket.close() }
        }
    }

    private val concurrencyGate = Semaphore(MAX_CONCURRENT_QUERIES)
    private val responseCache = ConcurrentHashMap<CacheKey, CacheEntry>()
    private val inFlight = ConcurrentHashMap<CacheKey, CompletableDeferred<ByteArray?>>()
    private val dohPool = ConcurrentLinkedDeque<PooledDohConn>()
    private val reaperLock = Any()
    private var idleReaperJob: Job? = null

    fun clearCache() {
        responseCache.clear()
    }

    /**
     * Proactively closes idle DoH TLS sockets (or all pooled sockets when [forceCloseAll] is true,
     * e.g., when screen turns off) so radio/modem never wakes up for stale Keep-Alive sockets.
     */
    fun evictIdleConnections(forceCloseAll: Boolean = false) {
        val now = SystemClock.elapsedRealtime()
        val keep = ArrayList<PooledDohConn>()
        while (true) {
            val conn = dohPool.pollFirst() ?: break
            val expired = forceCloseAll ||
                (now - conn.lastUsedMs) >= POOL_IDLE_TTL_MS ||
                conn.sslSocket.isClosed ||
                !conn.sslSocket.isConnected
            if (expired) {
                conn.closeQuietly()
            } else {
                keep.add(conn)
            }
        }
        for (conn in keep) {
            dohPool.offerLast(conn)
        }
        if (dohPool.isEmpty()) {
            synchronized(reaperLock) {
                idleReaperJob?.cancel()
                idleReaperJob = null
            }
        }
    }

    fun close() {
        synchronized(reaperLock) {
            idleReaperJob?.cancel()
            idleReaperJob = null
        }
        responseCache.clear()
        while (true) {
            val conn = dohPool.pollFirst() ?: break
            conn.closeQuietly()
        }
    }

    suspend fun forwardQuery(dnsPayload: ByteArray): ByteArray? {
        val cacheKey = extractCacheKey(dnsPayload)
        if (cacheKey != null) {
            val cached = responseCache[cacheKey]
            if (cached != null && System.currentTimeMillis() < cached.expiresAtMs) {
                return patchTransactionId(cached.responseTemplate, dnsPayload)
            }

            val newDeferred = CompletableDeferred<ByteArray?>()
            val existing = inFlight.putIfAbsent(cacheKey, newDeferred)
            if (existing != null) {
                val shared = existing.await() ?: return null
                return patchTransactionId(shared, dnsPayload)
            }

            try {
                val reply = concurrencyGate.withPermit {
                    withContext(dnsDispatcher) {
                        resolveUpstream(dnsPayload)
                    }
                }
                if (reply != null && reply.size >= 12) {
                    if (responseCache.size > MAX_CACHE_ENTRIES) {
                        evictExpiredCache()
                    }
                    responseCache[cacheKey] = CacheEntry(
                        responseTemplate = reply.copyOf(),
                        expiresAtMs = System.currentTimeMillis() + CACHE_TTL_MS,
                    )
                }
                newDeferred.complete(reply)
                return reply
            } catch (t: Throwable) {
                newDeferred.complete(null)
                throw t
            } finally {
                inFlight.remove(cacheKey, newDeferred)
            }
        }

        return concurrencyGate.withPermit {
            withContext(dnsDispatcher) {
                resolveUpstream(dnsPayload)
            }
        }
    }

    private fun resolveUpstream(dnsPayload: ByteArray): ByteArray? {
        val hasDoh = dohHost.isNotBlank()

        if (hasDoh) {
            sendDohQuery(primaryDns, dohHost, dohPath, dnsPayload)?.let { return it }
            if (secondaryDns.isNotBlank() && secondaryDns != primaryDns) {
                sendDohQuery(secondaryDns, dohHost, dohPath, dnsPayload)?.let { return it }
            }
            sendUdpDns(primaryDns, dnsPayload)?.let { return it }
            return null
        }

        sendUdpDns(primaryDns, dnsPayload)?.let { return it }
        sendDotQuery(primaryDns, dnsPayload)?.let { return it }
        if (secondaryDns.isNotBlank() && secondaryDns != primaryDns) {
            sendUdpDns(secondaryDns, dnsPayload)?.let { return it }
            sendDotQuery(secondaryDns, dnsPayload)?.let { return it }
        }
        return null
    }

    private fun sendDohQuery(
        serverIp: String,
        hostHeader: String,
        path: String,
        dnsPayload: ByteArray,
    ): ByteArray? {
        if (!SuimonPreferences.isValidIpv4(serverIp)) return null

        // 1. Try reusing an idle Keep-Alive TLS connection first (0ms handshake!)
        val pooled = borrowPooledConn(serverIp)
        if (pooled != null) {
            val reusedResult = executeHttpDohOnConn(pooled, hostHeader, path, dnsPayload)
            if (reusedResult != null) {
                returnPooledConn(pooled)
                return reusedResult
            }
            pooled.closeQuietly()
        }

        // 2. Open a fresh TLS connection and place it in the pool if server supports Keep-Alive
        val fresh = openDohConn(serverIp, hostHeader) ?: return null
        val result = executeHttpDohOnConn(fresh, hostHeader, path, dnsPayload)
        if (result != null) {
            returnPooledConn(fresh)
            return result
        }
        fresh.closeQuietly()
        return null
    }

    private fun borrowPooledConn(serverIp: String): PooledDohConn? {
        val now = SystemClock.elapsedRealtime()
        while (true) {
            val candidate = dohPool.pollFirst() ?: return null
            val expired = (now - candidate.lastUsedMs) >= POOL_IDLE_TTL_MS
            val dead = candidate.sslSocket.isClosed || !candidate.sslSocket.isConnected
            if (expired || dead) {
                candidate.closeQuietly()
                continue
            }
            if (candidate.serverIp == serverIp) {
                return candidate
            }
            candidate.closeQuietly()
        }
    }

    private fun returnPooledConn(conn: PooledDohConn) {
        conn.lastUsedMs = SystemClock.elapsedRealtime()
        if (dohPool.size < MAX_POOLED_CONNS && !conn.sslSocket.isClosed) {
            dohPool.offerFirst(conn)
            armIdleReaper()
        } else {
            conn.closeQuietly()
        }
    }

    private fun armIdleReaper() {
        val scope = reaperScope ?: return
        synchronized(reaperLock) {
            if (idleReaperJob?.isActive == true) return
            idleReaperJob = scope.launch(Dispatchers.IO) {
                while (dohPool.isNotEmpty()) {
                    delay(POOL_IDLE_TTL_MS)
                    evictIdleConnections(forceCloseAll = false)
                }
            }
        }
    }

    private fun openDohConn(serverIp: String, hostHeader: String): PooledDohConn? {
        val rawSock = Socket()
        var sslSocket: SSLSocket? = null
        return try {
            rawSock.bind(InetSocketAddress(0))
            if (!protectAndBindTcp(rawSock)) {
                rawSock.close()
                return null
            }
            rawSock.tcpNoDelay = true
            rawSock.keepAlive = false
            rawSock.soTimeout = DOH_TIMEOUT_MS
            rawSock.connect(InetSocketAddress(InetAddress.getByName(serverIp), 443), DOH_TIMEOUT_MS)

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSocket = factory.createSocket(rawSock, hostHeader, 443, true) as SSLSocket
            sslSocket.soTimeout = DOH_TIMEOUT_MS
            sslSocket.startHandshake()

            PooledDohConn(
                serverIp = serverIp,
                rawSocket = rawSock,
                sslSocket = sslSocket,
                input = BufferedInputStream(sslSocket.inputStream),
            )
        } catch (e: Exception) {
            Log.d(TAG, "DoH connect $serverIp ($hostHeader) failed (${e.javaClass.simpleName}): ${e.message}")
            runCatching { sslSocket?.close() }
            runCatching { rawSock.close() }
            null
        }
    }

    private fun executeHttpDohOnConn(
        conn: PooledDohConn,
        hostHeader: String,
        path: String,
        dnsPayload: ByteArray,
    ): ByteArray? {
        return try {
            val requestHeader = buildString {
                append("POST ").append(path.ifBlank { "/dns-query" }).append(" HTTP/1.1\r\n")
                append("Host: ").append(hostHeader).append("\r\n")
                append("Content-Type: application/dns-message\r\n")
                append("Accept: application/dns-message\r\n")
                append("Content-Length: ").append(dnsPayload.size).append("\r\n")
                append("Connection: keep-alive\r\n\r\n")
            }.toByteArray(Charsets.US_ASCII)

            val out = conn.sslSocket.outputStream
            out.write(requestHeader)
            out.write(dnsPayload)
            out.flush()

            val (body, shouldClose) = readHttpBody(conn.input) ?: return null
            if (shouldClose) {
                conn.closeQuietly()
            }
            body
        } catch (e: Exception) {
            Log.d(TAG, "DoH request ${conn.serverIp} failed (${e.javaClass.simpleName}): ${e.message}")
            null
        }
    }

    private fun sendDotQuery(serverIp: String, dnsPayload: ByteArray): ByteArray? {
        if (!SuimonPreferences.isValidIpv4(serverIp)) return null
        val rawSock = Socket()
        var sslSocket: SSLSocket? = null
        return try {
            rawSock.bind(InetSocketAddress(0))
            if (!protectAndBindTcp(rawSock)) return null
            rawSock.tcpNoDelay = true
            rawSock.soTimeout = DOH_TIMEOUT_MS
            rawSock.connect(InetSocketAddress(InetAddress.getByName(serverIp), 853), DOH_TIMEOUT_MS)

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSocket = factory.createSocket(rawSock, serverIp, 853, true) as SSLSocket
            sslSocket.soTimeout = DOH_TIMEOUT_MS
            sslSocket.startHandshake()

            val dos = DataOutputStream(sslSocket.outputStream)
            dos.writeShort(dnsPayload.size)
            dos.write(dnsPayload)
            dos.flush()

            val dis = DataInputStream(sslSocket.inputStream)
            val respLen = dis.readUnsignedShort()
            if (respLen < 12 || respLen > MAX_DNS_RESPONSE_SIZE) return null
            val resp = ByteArray(respLen)
            dis.readFully(resp)
            resp
        } catch (e: Exception) {
            Log.d(TAG, "DoT $serverIp failed (${e.javaClass.simpleName}): ${e.message}")
            null
        } finally {
            runCatching { sslSocket?.close() }
            runCatching { rawSock.close() }
        }
    }

    private fun sendUdpDns(serverIp: String, dnsPayload: ByteArray): ByteArray? {
        if (!SuimonPreferences.isValidIpv4(serverIp)) return null
        return try {
            DatagramSocket().use { socket ->
                if (!protectAndBindUdp(socket)) return null
                socket.soTimeout = UDP_TIMEOUT_MS
                val address = InetAddress.getByName(serverIp)
                val outPacket = DatagramPacket(dnsPayload, dnsPayload.size, address, DNS_PORT)
                socket.send(outPacket)

                val responseBuf = ByteArray(MAX_DNS_RESPONSE_SIZE)
                val inPacket = DatagramPacket(responseBuf, responseBuf.size)
                socket.receive(inPacket)

                responseBuf.copyOf(inPacket.length)
            }
        } catch (e: Exception) {
            Log.d(TAG, "UDP DNS $serverIp failed (${e.javaClass.simpleName}): ${e.message}")
            null
        }
    }

    private fun readHttpBody(input: BufferedInputStream): Pair<ByteArray, Boolean>? {
        return parseHttpBody(input)
    }

    private fun extractCacheKey(dnsPayload: ByteArray): CacheKey? {
        val qname = DnsPacketCodec.extractQname(dnsPayload) ?: return null
        var pos = 12
        while (pos < dnsPayload.size) {
            val len = dnsPayload[pos].toInt() and 0xFF
            if (len == 0) {
                pos++
                break
            }
            if ((len and 0xC0) != 0) return null
            pos += 1 + len
        }
        if (pos + 2 > dnsPayload.size) return null
        val qtype = ((dnsPayload[pos].toInt() and 0xFF) shl 8) or (dnsPayload[pos + 1].toInt() and 0xFF)
        return CacheKey(qname, qtype)
    }

    private fun patchTransactionId(template: ByteArray, request: ByteArray): ByteArray {
        val copy = template.copyOf()
        if (copy.size >= 2 && request.size >= 2) {
            copy[0] = request[0]
            copy[1] = request[1]
        }
        return copy
    }

    private fun evictExpiredCache() {
        val now = System.currentTimeMillis()
        responseCache.entries.removeIf { it.value.expiresAtMs <= now }
        if (responseCache.size > MAX_CACHE_ENTRIES) {
            responseCache.clear()
        }
    }

    companion object {
        private const val TAG = "LocalDnsForwarder"
        private const val DNS_PORT = 53
        private const val UDP_TIMEOUT_MS = 1_000
        private const val DOH_TIMEOUT_MS = 2_500
        private const val MAX_DNS_RESPONSE_SIZE = 4_096
        internal const val MAX_HTTP_BODY_BYTES = 65_536
        private const val MAX_HTTP_HEADER_LINES = 64
        private const val MAX_HTTP_LINE_LEN = 4_096
        private const val MAX_CONCURRENT_QUERIES = 16
        private const val MAX_CACHE_ENTRIES = 1_024
        private const val CACHE_TTL_MS = 300_000L
        private const val MAX_POOLED_CONNS = 4
        private const val POOL_IDLE_TTL_MS = 20_000L

        /**
         * Parses an HTTP/1.1 DoH response body with strict 64 KB ([MAX_HTTP_BODY_BYTES]) bounds on
         * per-chunk size, cumulative chunked body size, Content-Length, and EOF reads to prevent OOM.
         */
        internal fun parseHttpBody(input: BufferedInputStream): Pair<ByteArray, Boolean>? {
            val statusLine = readAsciiLine(input) ?: return null
            if (!statusLine.contains(" 200")) return null

            var contentLength = -1
            var isChunked = false
            var connectionClose = false
            var headerLines = 0
            while (true) {
                val line = readAsciiLine(input) ?: return null
                if (line.isEmpty()) break
                if (++headerLines > MAX_HTTP_HEADER_LINES) return null
                val lower = line.lowercase()
                if (lower.startsWith("content-length:")) {
                    contentLength = lower.substringAfter(":").trim().toIntOrNull() ?: return null
                } else if (lower.startsWith("transfer-encoding:") && lower.contains("chunked")) {
                    isChunked = true
                } else if (lower.startsWith("connection:") && lower.contains("close")) {
                    connectionClose = true
                }
            }

            if (isChunked) {
                val baos = ByteArrayOutputStream()
                var totalBytes = 0
                while (true) {
                    val sizeLine = readAsciiLine(input)?.trim() ?: return null
                    val chunkSizeLong = sizeLine.substringBefore(";").toLongOrNull(16) ?: return null
                    if (chunkSizeLong < 0L || chunkSizeLong > MAX_HTTP_BODY_BYTES.toLong()) {
                        return null
                    }
                    val chunkSize = chunkSizeLong.toInt()
                    if (chunkSize == 0) {
                        readAsciiLine(input)
                        break
                    }
                    if (totalBytes + chunkSize > MAX_HTTP_BODY_BYTES) {
                        return null
                    }
                    val chunk = ByteArray(chunkSize)
                    if (!readFully(input, chunk)) return null
                    baos.write(chunk)
                    totalBytes += chunkSize
                    readAsciiLine(input)
                }
                val bytes = baos.toByteArray()
                return if (bytes.size >= 12) bytes to connectionClose else null
            }

            if (contentLength >= 0) {
                if (contentLength < 12 || contentLength > MAX_HTTP_BODY_BYTES) return null
                val body = ByteArray(contentLength)
                return if (readFully(input, body)) body to connectionClose else null
            }

            // Unknown length without chunked encoding -> read until EOF capped at 64 KB
            val baos = ByteArrayOutputStream()
            val buf = ByteArray(1024)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                if (baos.size() + n > MAX_HTTP_BODY_BYTES) return null
                baos.write(buf, 0, n)
            }
            val bytes = baos.toByteArray()
            return if (bytes.size >= 12) bytes to true else null
        }

        private fun readAsciiLine(input: BufferedInputStream): String? {
            val sb = StringBuilder()
            var sawAny = false
            while (true) {
                val b = input.read()
                if (b == -1) return if (sawAny) sb.toString() else null
                sawAny = true
                if (b == '\n'.code) break
                if (b != '\r'.code) {
                    if (sb.length >= MAX_HTTP_LINE_LEN) return null
                    sb.append(b.toChar())
                }
            }
            return sb.toString()
        }

        private fun readFully(input: BufferedInputStream, target: ByteArray): Boolean {
            var offset = 0
            while (offset < target.size) {
                val n = input.read(target, offset, target.size - offset)
                if (n <= 0) return false
                offset += n
            }
            return true
        }
    }
}
