package io.github.mizulabs.suimon.vpn.forwarder

import android.os.SystemClock
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Battery-optimized single-thread NIO [Selector] IPv4 UDP forwarder using non-blocking [DatagramChannel]s.
 *
 * - Blocks infinitely in `Selector.select()` when no UDP flows are active (0% idle CPU).
 * - Computes exact deadline to oldest session expiry when flows are open (no 1-second polling).
 * - Reuses a single RX [ByteBuffer] and TX packet [ByteArray] for zero-allocation replies.
 */
class LocalUdpForwarder(
    @Suppress("UNUSED_PARAMETER") scope: CoroutineScope,
    private val protectSocket: (DatagramSocket) -> Boolean,
    private val writeToTun: (ByteArray, Int) -> Unit,
) {
    private data class SessionKey(
        val srcPort: Int,
        val dstIpInt: Int,
        val dstPort: Int,
    )

    private class UdpSession(
        val key: SessionKey,
        val clientIp: ByteArray,
        val remoteIp: ByteArray,
        val remoteAddr: InetSocketAddress,
        val channel: DatagramChannel,
        var selectionKey: SelectionKey,
        var lastActiveMs: Long = SystemClock.elapsedRealtime(),
    )

    private val sessions = ConcurrentHashMap<SessionKey, UdpSession>()
    private val pendingTasks = ConcurrentLinkedQueue<() -> Unit>()
    private val running = AtomicBoolean(true)

    @Volatile
    private var selector: Selector = Selector.open()

    // Reusable single-thread selector TX buffer (IPv4 20B + UDP 8B + 4096B payload)
    private val txPacketBuf = ByteArray(Ipv4PacketUtils.IPV4_HEADER_LEN + Ipv4PacketUtils.UDP_HEADER_LEN + RX_BUFFER_SIZE)

    private val selectorThread: Thread = Thread(::runSelectorLoop, "SuimonUdpSelector").apply {
        isDaemon = true
        priority = Thread.NORM_PRIORITY
        start()
    }

    fun handleIpv4UdpPacket(packet: ByteArray, length: Int) {
        if (!running.get()) return
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < Ipv4PacketUtils.IPV4_HEADER_LEN || length < ihl + Ipv4PacketUtils.UDP_HEADER_LEN) return

        val srcPort = Ipv4PacketUtils.readUInt16(packet, ihl)
        val dstPort = Ipv4PacketUtils.readUInt16(packet, ihl + 2)
        val dstIpInt = Ipv4PacketUtils.readInt32(packet, 16)
        val payloadOffset = ihl + Ipv4PacketUtils.UDP_HEADER_LEN
        val payloadLen = length - payloadOffset
        if (payloadLen <= 0) return

        val payload = packet.copyOfRange(payloadOffset, payloadOffset + payloadLen)
        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        val key = SessionKey(srcPort, dstIpInt, dstPort)

        pendingTasks.add {
            sendOnSelector(key, srcIp, dstIp, payload)
        }
        selector.wakeup()
    }

    fun closeAll() {
        if (!running.compareAndSet(true, false)) return
        selector.wakeup()
        runCatching { selectorThread.join(500L) }
        val all = sessions.values.toList()
        sessions.clear()
        all.forEach { closeSession(it) }
        runCatching { selector.close() }
    }

    private fun runSelectorLoop() {
        val readBuf = ByteBuffer.allocate(RX_BUFFER_SIZE)
        var consecutiveZeroSelects = 0

        try {
            while (running.get() && selector.isOpen) {
                drainPendingTasks()
                if (!running.get()) break

                val currentSelector = selector
                var wasBlockingSelect = false
                var selectTimeoutMs = 0L
                val selectStartNs = System.nanoTime()

                val ready = try {
                    if (sessions.isEmpty()) {
                        // 100% blocking kernel wait — zero CPU wakeups when idle!
                        wasBlockingSelect = true
                        currentSelector.select()
                    } else {
                        val nowMs = SystemClock.elapsedRealtime()
                        val timeoutMs = computeNextExpiryTimeoutMs(nowMs)
                        if (timeoutMs <= 0L) {
                            reapExpiredSessions(nowMs)
                            consecutiveZeroSelects = 0
                            continue
                        }
                        selectTimeoutMs = timeoutMs
                        currentSelector.select(timeoutMs)
                    }
                } catch (_: Exception) {
                    if (!running.get()) break
                    consecutiveZeroSelects = 0
                    continue
                }

                val selectElapsedNs = System.nanoTime() - selectStartNs
                val hadPendingWakeup = pendingTasks.isNotEmpty()

                drainPendingTasks()
                if (!running.get()) break

                if (ready > 0) {
                    consecutiveZeroSelects = 0
                    val iter = currentSelector.selectedKeys().iterator()
                    while (iter.hasNext()) {
                        val selKey = iter.next()
                        iter.remove()
                        if (!selKey.isValid || !selKey.isReadable) continue
                        val session = selKey.attachment() as? UdpSession
                        if (session == null) {
                            runCatching { selKey.cancel() }
                            continue
                        }

                        try {
                            readBuf.clear()
                            val sender = session.channel.receive(readBuf)
                            if (sender != null) {
                                val bytesRead = readBuf.position()
                                if (bytesRead > 0) {
                                    session.lastActiveMs = SystemClock.elapsedRealtime()
                                    val len = Ipv4PacketUtils.buildIpv4UdpPacketInto(
                                        srcIp = session.remoteIp,
                                        dstIp = session.clientIp,
                                        srcPort = session.key.dstPort,
                                        dstPort = session.key.srcPort,
                                        payload = readBuf.array(),
                                        payloadLength = bytesRead,
                                        out = txPacketBuf,
                                    )
                                    writeToTun(txPacketBuf, len)
                                }
                            }
                        } catch (_: Exception) {
                            sessions.remove(session.key, session)
                            closeSession(session)
                        }
                    }
                } else if (!hadPendingWakeup &&
                    selectElapsedNs < SPIN_THRESHOLD_NS &&
                    (wasBlockingSelect || selectTimeoutMs >= SPIN_MIN_TIMEOUT_MS)
                ) {
                    // Netty-style Zero-Selected-Keys Spin Detector for UDP NIO selector
                    consecutiveZeroSelects++
                    if (consecutiveZeroSelects >= MAX_ZERO_SELECT_SPINS) {
                        Log.w(
                            TAG,
                            "Detected NIO UDP Selector spin ($consecutiveZeroSelects zero-selects < 5ms); rebuilding selector",
                        )
                        consecutiveZeroSelects = 0
                        if (!rebuildSelectorOnLoop()) {
                            runCatching { Thread.sleep(1L) }
                        }
                    }
                } else {
                    consecutiveZeroSelects = 0
                }

                if (sessions.isNotEmpty()) {
                    reapExpiredSessions(SystemClock.elapsedRealtime())
                }
            }
        } catch (e: Exception) {
            if (running.get()) {
                Log.w(TAG, "UDP selector loop stopped: ${e.message}")
            }
        } finally {
            val all = sessions.values.toList()
            sessions.clear()
            all.forEach { closeSession(it) }
            runCatching { selector.close() }
        }
    }

    private fun rebuildSelectorOnLoop(): Boolean {
        val oldSelector = selector
        val newSelector = runCatching { Selector.open() }.getOrNull() ?: return false
        var migrated = 0
        for (session in sessions.values.toList()) {
            val ch = session.channel
            runCatching { session.selectionKey.cancel() }
            if (!ch.isOpen) {
                sessions.remove(session.key, session)
                closeSession(session)
                continue
            }
            val newKey = runCatching { ch.register(newSelector, SelectionKey.OP_READ, session) }.getOrNull()
            if (newKey != null) {
                session.selectionKey = newKey
                migrated++
            } else {
                sessions.remove(session.key, session)
                closeSession(session)
            }
        }
        selector = newSelector
        runCatching { oldSelector.close() }
        Log.i(TAG, "Rebuilt UDP NIO Selector cleanly (migrated $migrated channels)")
        return true
    }

    private fun computeNextExpiryTimeoutMs(nowMs: Long): Long {
        var soonestRemaining = Long.MAX_VALUE
        for (session in sessions.values) {
            val remaining = (session.lastActiveMs + SESSION_IDLE_TIMEOUT_MS) - nowMs
            if (remaining < soonestRemaining) {
                soonestRemaining = remaining
            }
        }
        return if (soonestRemaining == Long.MAX_VALUE) 0L else soonestRemaining.coerceAtLeast(0L)
    }

    private fun reapExpiredSessions(nowMs: Long) {
        val cutoff = nowMs - SESSION_IDLE_TIMEOUT_MS
        val iter = sessions.entries.iterator()
        while (iter.hasNext()) {
            val session = iter.next().value
            if (session.lastActiveMs <= cutoff) {
                iter.remove()
                closeSession(session)
            }
        }
    }

    private fun drainPendingTasks() {
        while (true) {
            val task = pendingTasks.poll() ?: break
            runCatching { task() }
        }
    }

    private fun sendOnSelector(
        key: SessionKey,
        srcIp: ByteArray,
        dstIp: ByteArray,
        payload: ByteArray,
    ) {
        var session = sessions[key]
        if (session == null) {
            if (sessions.size >= MAX_SESSIONS) {
                val oldest = sessions.values.minByOrNull { it.lastActiveMs }
                if (oldest != null) {
                    sessions.remove(oldest.key, oldest)
                    closeSession(oldest)
                }
            }
            try {
                val ch = DatagramChannel.open()
                ch.configureBlocking(false)
                if (!protectSocket(ch.socket())) {
                    runCatching { ch.close() }
                    return
                }
                val remoteAddr = InetSocketAddress(Ipv4PacketUtils.ipBytesToInetAddress(dstIp), key.dstPort)
                val selKey = ch.register(selector, SelectionKey.OP_READ)
                session = UdpSession(
                    key = key,
                    clientIp = srcIp,
                    remoteIp = dstIp,
                    remoteAddr = remoteAddr,
                    channel = ch,
                    selectionKey = selKey,
                )
                selKey.attach(session)
                sessions[key] = session
            } catch (e: Exception) {
                Log.d(TAG, "UDP channel open failed: ${e.message}")
                return
            }
        }

        session.lastActiveMs = SystemClock.elapsedRealtime()
        runCatching {
            session.channel.send(ByteBuffer.wrap(payload), session.remoteAddr)
        }.onFailure {
            sessions.remove(key, session)
            closeSession(session)
        }
    }

    private fun closeSession(session: UdpSession) {
        runCatching { session.selectionKey.cancel() }
        runCatching { session.channel.close() }
    }

    companion object {
        private const val TAG = "LocalUdpForwarder"
        private const val RX_BUFFER_SIZE = 4_096
        private const val MAX_SESSIONS = 256
        private const val SESSION_IDLE_TIMEOUT_MS = 30_000L
        private const val SPIN_THRESHOLD_NS = 5_000_000L
        private const val SPIN_MIN_TIMEOUT_MS = 5L
        private const val MAX_ZERO_SELECT_SPINS = 10
    }
}
