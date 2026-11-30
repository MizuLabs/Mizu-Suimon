package io.github.mizulabs.suimon.vpn.forwarder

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
 * Single-thread NIO [Selector] IPv4 UDP forwarder using non-blocking [DatagramChannel]s.
 * Handles up to 256 simultaneous UDP flows on 1 dedicated thread with zero Dispatchers.IO overhead.
 */
class LocalUdpForwarder(
    @Suppress("UNUSED_PARAMETER") scope: CoroutineScope,
    private val protectSocket: (DatagramSocket) -> Boolean,
    private val writeToTun: (ByteArray) -> Unit,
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
        val selectionKey: SelectionKey,
        var lastActiveMs: Long = System.currentTimeMillis(),
    )

    private val sessions = ConcurrentHashMap<SessionKey, UdpSession>()
    private val pendingTasks = ConcurrentLinkedQueue<() -> Unit>()
    private val running = AtomicBoolean(true)
    private val selector: Selector = Selector.open()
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
        val readBuf = ByteBuffer.allocate(4_096)
        var lastReapMs = System.currentTimeMillis()

        try {
            while (running.get() && selector.isOpen) {
                drainPendingTasks()

                val ready = try {
                    selector.select(1_000L)
                } catch (_: Exception) {
                    if (!running.get()) break
                    continue
                }

                drainPendingTasks()

                if (ready > 0) {
                    val iter = selector.selectedKeys().iterator()
                    while (iter.hasNext()) {
                        val selKey = iter.next()
                        iter.remove()
                        if (!selKey.isValid || !selKey.isReadable) continue
                        val session = selKey.attachment() as? UdpSession ?: continue

                        try {
                            readBuf.clear()
                            val sender = session.channel.receive(readBuf)
                            if (sender != null) {
                                val bytesRead = readBuf.position()
                                if (bytesRead > 0) {
                                    session.lastActiveMs = System.currentTimeMillis()
                                    val reply = Ipv4PacketUtils.buildIpv4UdpPacket(
                                        srcIp = session.remoteIp,
                                        dstIp = session.clientIp,
                                        srcPort = session.key.dstPort,
                                        dstPort = session.key.srcPort,
                                        payload = readBuf.array(),
                                        payloadLength = bytesRead,
                                    )
                                    writeToTun(reply)
                                }
                            }
                        } catch (_: Exception) {
                            sessions.remove(session.key, session)
                            closeSession(session)
                        }
                    }
                }

                val now = System.currentTimeMillis()
                if (now - lastReapMs >= 10_000L) {
                    lastReapMs = now
                    val cutoff = now - SESSION_IDLE_TIMEOUT_MS
                    val expired = sessions.values.filter { it.lastActiveMs < cutoff }
                    for (s in expired) {
                        sessions.remove(s.key, s)
                        closeSession(s)
                    }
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

        session.lastActiveMs = System.currentTimeMillis()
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
        private const val MAX_SESSIONS = 256
        private const val SESSION_IDLE_TIMEOUT_MS = 30_000L
    }
}
