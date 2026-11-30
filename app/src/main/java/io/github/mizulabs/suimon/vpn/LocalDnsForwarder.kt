package io.github.mizulabs.suimon.vpn

import android.util.Log
import io.github.mizulabs.suimon.data.SuimonPreferences
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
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
class LocalDnsForwarder(
    private val protectAndBindUdp: (DatagramSocket) -> Boolean,
    private val protectAndBindTcp: (Socket) -> Boolean,
    private val primaryDns: String,
    private val secondaryDns: String,
    private val dohHost: String = "",
    private val dohPath: String = "/dns-query",
) {
    private data class CacheKey(val qname: String, val qtype: Int)
    private data class CacheEntry(val responseTemplate: ByteArray, val expiresAtMs: Long)
    private class PooledDohConn(
        val serverIp: String,
        val rawSocket: Socket,
        val sslSocket: SSLSocket,
        val input: BufferedInputStream,
        @Volatile var lastUsedMs: Long = System.currentTimeMillis(),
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

    fun clearCache() {
        responseCache.clear()
    }

    fun close() {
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
                    withContext(Dispatchers.IO) {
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
            withContext(Dispatchers.IO) {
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
        val now = System.currentTimeMillis()
        while (true) {
            val candidate = dohPool.pollFirst() ?: return null
            val expired = (now - candidate.lastUsedMs) > POOL_IDLE_TTL_MS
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
        conn.lastUsedMs = System.currentTimeMillis()
        if (dohPool.size < MAX_POOLED_CONNS && !conn.sslSocket.isClosed) {
            dohPool.offerFirst(conn)
        } else {
            conn.closeQuietly()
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
        val statusLine = readAsciiLine(input) ?: return null
        if (!statusLine.contains(" 200")) return null

        var contentLength = -1
        var isChunked = false
        var connectionClose = false
        while (true) {
            val line = readAsciiLine(input) ?: return null
            if (line.isEmpty()) break
            val lower = line.lowercase()
            if (lower.startsWith("content-length:")) {
                contentLength = lower.substringAfter(":").trim().toIntOrNull() ?: -1
            } else if (lower.startsWith("transfer-encoding:") && lower.contains("chunked")) {
                isChunked = true
            } else if (lower.startsWith("connection:") && lower.contains("close")) {
                connectionClose = true
            }
        }

        if (isChunked) {
            val baos = ByteArrayOutputStream()
            while (true) {
                val sizeLine = readAsciiLine(input)?.trim() ?: break
                val chunkSize = sizeLine.substringBefore(";").toIntOrNull(16) ?: break
                if (chunkSize == 0) {
                    readAsciiLine(input)
                    break
                }
                val chunk = ByteArray(chunkSize)
                if (!readFully(input, chunk)) return null
                baos.write(chunk)
                readAsciiLine(input)
            }
            val bytes = baos.toByteArray()
            return if (bytes.size >= 12) bytes to connectionClose else null
        }

        if (contentLength in 12..MAX_DNS_RESPONSE_SIZE) {
            val body = ByteArray(contentLength)
            return if (readFully(input, body)) body to connectionClose else null
        }

        // Unknown length without chunked encoding -> read until EOF and mark socket for close
        val baos = ByteArrayOutputStream()
        val buf = ByteArray(1024)
        while (true) {
            val n = input.read(buf)
            if (n <= 0) break
            baos.write(buf, 0, n)
            if (baos.size() > MAX_DNS_RESPONSE_SIZE) break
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
            if (b != '\r'.code) sb.append(b.toChar())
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
        private const val MAX_CONCURRENT_QUERIES = 32
        private const val MAX_CACHE_ENTRIES = 1_024
        private const val CACHE_TTL_MS = 300_000L
        private const val MAX_POOLED_CONNS = 4
        private const val POOL_IDLE_TTL_MS = 25_000L
    }
}
