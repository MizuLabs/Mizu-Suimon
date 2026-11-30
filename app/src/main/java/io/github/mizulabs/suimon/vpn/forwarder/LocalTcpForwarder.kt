package io.github.mizulabs.suimon.vpn.forwarder

import android.util.Log
import io.github.mizulabs.suimon.vpn.DnsPacketCodec
import io.github.mizulabs.suimon.vpn.PacketInspector
import io.github.mizulabs.suimon.vpn.TlsSniParser
import kotlinx.coroutines.CoroutineScope
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.random.Random

/**
 * High-performance, single-thread NIO [Selector] IPv4 TCP forwarder.
 *
 * Replaces thread-per-socket blocking I/O (which starved Dispatchers.IO under Chrome concurrency)
 * with a single non-blocking event loop handling 512+ simultaneous TCP/HTTPS sessions using
 * just 1 thread, zero `SocketAdaptor` blockingLock contention, and multi-segment TLS SNI inspection.
 */
class LocalTcpForwarder(
    @Suppress("UNUSED_PARAMETER") scope: CoroutineScope,
    private val protectSocket: (Socket) -> Boolean,
    private val writeToTun: (ByteArray) -> Unit,
    private val isFilterActiveProvider: () -> Boolean = { true },
    private val blockedDomainsProvider: () -> Set<String>,
    private val onSniBlocked: (String) -> Unit,
    private val onDohBlocked: () -> Unit,
) {
    private data class SessionKey(
        val srcPort: Int,
        val dstIpInt: Int,
        val dstPort: Int,
    )

    private enum class TcpState {
        CONNECTING,
        ESTABLISHED,
        FIN_WAIT,
        CLOSED,
    }

    private class TcpSession(
        val key: SessionKey,
        val clientIp: ByteArray,
        val remoteIp: ByteArray,
        var state: TcpState,
        var clientSeq: Long,
        var serverSeq: Long,
        var lastActiveMs: Long = System.currentTimeMillis(),
        var sniResolved: Boolean = false,
        var resolvedSniHost: String? = null,
        val tlsHelloBuffer: ByteArrayOutputStream = ByteArrayOutputStream(2048),
        val pendingWrites: ArrayDeque<ByteBuffer> = ArrayDeque(),
        var channel: SocketChannel? = null,
        var selectionKey: SelectionKey? = null,
    )

    private val sessions = ConcurrentHashMap<SessionKey, TcpSession>()
    private val pendingTasks = ConcurrentLinkedQueue<() -> Unit>()
    private val running = AtomicBoolean(true)
    private val selector: Selector = Selector.open()
    private val selectorThread: Thread = Thread(::runSelectorLoop, "SuimonTcpSelector").apply {
        isDaemon = true
        priority = Thread.NORM_PRIORITY
        start()
    }

    fun handleIpv4TcpPacket(packet: ByteArray, length: Int) {
        if (!running.get()) return
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < Ipv4PacketUtils.IPV4_HEADER_LEN || length < ihl + Ipv4PacketUtils.TCP_BASE_HEADER_LEN) return

        val tcpHeaderLen = ((packet[ihl + 12].toInt() ushr 4) and 0x0F) * 4
        if (tcpHeaderLen < Ipv4PacketUtils.TCP_BASE_HEADER_LEN || length < ihl + tcpHeaderLen) return

        val srcPort = Ipv4PacketUtils.readUInt16(packet, ihl)
        val dstPort = Ipv4PacketUtils.readUInt16(packet, ihl + 2)
        val incomingSeq = Ipv4PacketUtils.readUInt32(packet, ihl + 4)
        val incomingAck = Ipv4PacketUtils.readUInt32(packet, ihl + 8)
        val flags = packet[ihl + 13].toInt() and 0xFF
        val dstIpInt = Ipv4PacketUtils.readInt32(packet, 16)
        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)

        val payloadOffset = ihl + tcpHeaderLen
        val payloadLen = (length - payloadOffset).coerceAtLeast(0)
        val payload = if (payloadLen > 0) packet.copyOfRange(payloadOffset, payloadOffset + payloadLen) else null

        enqueue {
            processPacketOnSelector(
                key = SessionKey(srcPort, dstIpInt, dstPort),
                srcIp = srcIp,
                dstIp = dstIp,
                incomingSeq = incomingSeq,
                incomingAck = incomingAck,
                flags = flags,
                payload = payload,
            )
        }
    }

    fun resetBlockedSessions(blockedDomains: Set<String>) {
        if (blockedDomains.isEmpty() || !running.get()) return
        enqueue {
            val targets = sessions.values.filter { session ->
                val host = session.resolvedSniHost
                host != null && (
                    PacketInspector.isDohProviderHostname(host) ||
                        DnsPacketCodec.isDomainBlocked(host, blockedDomains)
                    )
            }
            for (session in targets) {
                resetAndCloseOnSelector(session, 0)
            }
        }
    }

    fun resetAllSessions() {
        if (!running.get()) return
        enqueue {
            val all = sessions.values.toList()
            for (session in all) {
                resetAndCloseOnSelector(session, 0)
            }
        }
    }

    fun closeAll() {
        if (!running.compareAndSet(true, false)) return
        selector.wakeup()
        runCatching { selectorThread.join(500L) }
        val all = sessions.values.toList()
        sessions.clear()
        all.forEach { closeSessionResources(it) }
        runCatching { selector.close() }
    }

    private fun enqueue(task: () -> Unit) {
        pendingTasks.add(task)
        selector.wakeup()
    }

    private fun runSelectorLoop() {
        val readBuf = ByteBuffer.allocate(TCP_MSS)
        var lastReapMs = System.currentTimeMillis()

        try {
            while (running.get() && selector.isOpen) {
                drainPendingTasks()

                val readyCount = try {
                    selector.select(SELECT_TIMEOUT_MS)
                } catch (_: Exception) {
                    if (!running.get()) break
                    continue
                }

                drainPendingTasks()

                if (readyCount > 0) {
                    val iter = selector.selectedKeys().iterator()
                    while (iter.hasNext()) {
                        val selKey = iter.next()
                        iter.remove()
                        if (!selKey.isValid) continue
                        val session = selKey.attachment() as? TcpSession ?: continue

                        try {
                            if (selKey.isConnectable) {
                                handleConnectable(session, selKey)
                            }
                            if (selKey.isValid && selKey.isWritable) {
                                handleWritable(session, selKey)
                            }
                            if (selKey.isValid && selKey.isReadable) {
                                handleReadable(session, selKey, readBuf)
                            }
                        } catch (e: Exception) {
                            Log.d(TAG, "TCP session :${session.key.dstPort} error: ${e.message}")
                            resetAndCloseOnSelector(session, 0)
                        }
                    }
                }

                val now = System.currentTimeMillis()
                if (now - lastReapMs >= REAP_INTERVAL_MS) {
                    lastReapMs = now
                    reapExpiredSessions(now)
                }
            }
        } catch (e: Exception) {
            if (running.get()) {
                Log.w(TAG, "Selector loop stopped unexpectedly: ${e.message}")
            }
        } finally {
            val all = sessions.values.toList()
            sessions.clear()
            all.forEach { closeSessionResources(it) }
            runCatching { selector.close() }
        }
    }

    private fun drainPendingTasks() {
        while (true) {
            val task = pendingTasks.poll() ?: break
            runCatching { task() }.onFailure { e ->
                Log.d(TAG, "Selector task failed: ${e.message}")
            }
        }
    }

    private fun processPacketOnSelector(
        key: SessionKey,
        srcIp: ByteArray,
        dstIp: ByteArray,
        incomingSeq: Long,
        incomingAck: Long,
        flags: Int,
        payload: ByteArray?,
    ) {
        val payloadLen = payload?.size ?: 0
        val isSyn = (flags and Ipv4PacketUtils.TCP_SYN) != 0
        val isAck = (flags and Ipv4PacketUtils.TCP_ACK) != 0
        val isFin = (flags and Ipv4PacketUtils.TCP_FIN) != 0
        val isRst = (flags and Ipv4PacketUtils.TCP_RST) != 0

        if (isRst) {
            sessions.remove(key)?.let { closeSessionResources(it) }
            return
        }

        if (isSyn && !isAck) {
            handleSynOnSelector(key, srcIp, dstIp, incomingSeq)
            return
        }

        val session = sessions[key]
        if (session == null) {
            if (!isFin) {
                sendStatelessRst(srcIp, dstIp, key.srcPort, key.dstPort, incomingSeq, incomingAck, isAck, payloadLen)
            }
            return
        }

        session.lastActiveMs = System.currentTimeMillis()

        if (payload != null && payloadLen > 0) {
            val seqDiff = (incomingSeq - session.clientSeq).toInt()
            if (seqDiff == 0) {
                session.clientSeq = (session.clientSeq + payloadLen.toLong()) and 0xFFFFFFFFL

                if (!session.sniResolved && key.dstPort == 443) {
                    val blocked = inspectAndBufferTlsClientHello(session, payload, enforceFilter = isFilterActiveProvider())
                    if (blocked) {
                        resetAndCloseOnSelector(session, 0)
                        return
                    }
                } else {
                    session.sniResolved = true
                    queueWriteToRemote(session, payload)
                }
                sendAck(session)
            } else {
                sendAck(session)
            }
        }

        if (isFin) {
            val finSeq = (incomingSeq + payloadLen.toLong()) and 0xFFFFFFFFL
            if ((finSeq - session.clientSeq).toInt() == 0) {
                session.clientSeq = (session.clientSeq + 1L) and 0xFFFFFFFFL
            }
            if (session.state == TcpState.FIN_WAIT) {
                sendAck(session)
            } else {
                sendFinAck(session)
            }
            sessions.remove(key, session)
            closeSessionResources(session)
        } else if (isAck && session.state == TcpState.FIN_WAIT && incomingAck == session.serverSeq) {
            sessions.remove(key, session)
            closeSessionResources(session)
        }
    }

    private fun handleSynOnSelector(
        key: SessionKey,
        clientIp: ByteArray,
        remoteIp: ByteArray,
        clientInitialSeq: Long,
    ) {
        val existing = sessions[key]
        if (existing != null && existing.state == TcpState.CONNECTING) {
            return
        }
        sessions.remove(key)?.let { closeSessionResources(it) }
        if (sessions.size >= MAX_SESSIONS) {
            evictOldestSession()
        }

        val initialServerSeq = Random.nextInt(1, Int.MAX_VALUE).toLong() and 0xFFFFFFFFL
        val session = TcpSession(
            key = key,
            clientIp = clientIp,
            remoteIp = remoteIp,
            state = TcpState.CONNECTING,
            clientSeq = (clientInitialSeq + 1L) and 0xFFFFFFFFL,
            serverSeq = initialServerSeq,
        )

        try {
            val channel = SocketChannel.open()
            channel.configureBlocking(false)
            val sock = channel.socket()
            if (!protectSocket(sock)) {
                Log.w(TAG, "VpnService.protect() failed for NIO TCP socket")
                runCatching { channel.close() }
                resetAndCloseOnSelector(session, 0)
                return
            }
            sock.tcpNoDelay = true
            session.channel = channel

            val remoteAddr = InetSocketAddress(Ipv4PacketUtils.ipBytesToInetAddress(remoteIp), key.dstPort)
            val connectedImmediately = channel.connect(remoteAddr)
            sessions[key] = session

            if (connectedImmediately) {
                session.selectionKey = channel.register(selector, SelectionKey.OP_READ, session)
                completeHandshake(session)
            } else {
                session.selectionKey = channel.register(selector, SelectionKey.OP_CONNECT, session)
            }
        } catch (e: Exception) {
            Log.d(TAG, "TCP connect init :${key.dstPort} failed: ${e.message}")
            resetAndCloseOnSelector(session, 0)
        }
    }

    private fun handleConnectable(session: TcpSession, selKey: SelectionKey) {
        val ch = session.channel ?: return
        if (!ch.finishConnect()) return
        completeHandshake(session)
        val ops = if (session.pendingWrites.isNotEmpty()) {
            SelectionKey.OP_READ or SelectionKey.OP_WRITE
        } else {
            SelectionKey.OP_READ
        }
        selKey.interestOps(ops)
    }

    private fun completeHandshake(session: TcpSession) {
        session.state = TcpState.ESTABLISHED
        session.lastActiveMs = System.currentTimeMillis()
        val synAck = Ipv4PacketUtils.buildIpv4TcpPacket(
            srcIp = session.remoteIp,
            dstIp = session.clientIp,
            srcPort = session.key.dstPort,
            dstPort = session.key.srcPort,
            seq = session.serverSeq,
            ack = session.clientSeq,
            flags = Ipv4PacketUtils.TCP_SYN or Ipv4PacketUtils.TCP_ACK,
            mssOption = TCP_MSS,
        )
        session.serverSeq = (session.serverSeq + 1L) and 0xFFFFFFFFL
        writeToTun(synAck)
    }

    private fun handleWritable(session: TcpSession, selKey: SelectionKey) {
        val ch = session.channel ?: return
        while (session.pendingWrites.isNotEmpty()) {
            val head = session.pendingWrites.peekFirst() ?: break
            ch.write(head)
            session.lastActiveMs = System.currentTimeMillis()
            if (head.hasRemaining()) {
                return
            }
            session.pendingWrites.pollFirst()
        }
        if (selKey.isValid) {
            selKey.interestOps(SelectionKey.OP_READ)
        }
    }

    private fun handleReadable(session: TcpSession, selKey: SelectionKey, readBuf: ByteBuffer) {
        val ch = session.channel ?: return
        // Read up to 8 chunks per selector turn to balance throughput and fairness across sessions
        repeat(8) {
            readBuf.clear()
            val n = ch.read(readBuf)
            if (n < 0) {
                session.state = TcpState.FIN_WAIT
                sendFinAck(session)
                selKey.interestOps(0)
                return
            }
            if (n == 0) return

            session.lastActiveMs = System.currentTimeMillis()
            val dataPacket = Ipv4PacketUtils.buildIpv4TcpPacket(
                srcIp = session.remoteIp,
                dstIp = session.clientIp,
                srcPort = session.key.dstPort,
                dstPort = session.key.srcPort,
                seq = session.serverSeq,
                ack = session.clientSeq,
                flags = Ipv4PacketUtils.TCP_PSH or Ipv4PacketUtils.TCP_ACK,
                payload = readBuf.array(),
                payloadLength = n,
            )
            session.serverSeq = (session.serverSeq + n.toLong()) and 0xFFFFFFFFL
            writeToTun(dataPacket)
        }
    }

    private fun queueWriteToRemote(session: TcpSession, data: ByteArray) {
        if (data.isEmpty()) return
        session.pendingWrites.addLast(ByteBuffer.wrap(data))
        val selKey = session.selectionKey
        if (selKey != null && selKey.isValid && session.state == TcpState.ESTABLISHED) {
            val ops = selKey.interestOps()
            if ((ops and SelectionKey.OP_WRITE) == 0) {
                selKey.interestOps(ops or SelectionKey.OP_WRITE)
            }
        }
    }

    private fun inspectAndBufferTlsClientHello(
        session: TcpSession,
        chunk: ByteArray,
        enforceFilter: Boolean,
    ): Boolean {
        val buf = session.tlsHelloBuffer
        buf.write(chunk)
        val assembled = buf.toByteArray()

        if (assembled.isEmpty() || (assembled[0].toInt() and 0xFF) != 0x16) {
            session.sniResolved = true
            buf.reset()
            queueWriteToRemote(session, assembled)
            return false
        }

        if (assembled.size < 5) return false

        val recordLen = ((assembled[3].toInt() and 0xFF) shl 8) or (assembled[4].toInt() and 0xFF)
        val fullRecordSize = 5 + recordLen
        if (assembled.size < fullRecordSize && assembled.size < MAX_TLS_HELLO_BUFFER) {
            return false
        }

        session.sniResolved = true
        buf.reset()

        val sni = TlsSniParser.extractSniHostname(assembled, 0, assembled.size)
        session.resolvedSniHost = sni
        if (enforceFilter && sni != null) {
            if (PacketInspector.isDohProviderHostname(sni)) {
                onDohBlocked()
                return true
            }
            if (DnsPacketCodec.isDomainBlocked(sni, blockedDomainsProvider())) {
                onSniBlocked(sni)
                return true
            }
        }

        queueWriteToRemote(session, assembled)
        return false
    }

    private fun sendAck(session: TcpSession) {
        val ackPacket = Ipv4PacketUtils.buildIpv4TcpPacket(
            srcIp = session.remoteIp,
            dstIp = session.clientIp,
            srcPort = session.key.dstPort,
            dstPort = session.key.srcPort,
            seq = session.serverSeq,
            ack = session.clientSeq,
            flags = Ipv4PacketUtils.TCP_ACK,
        )
        writeToTun(ackPacket)
    }

    private fun sendFinAck(session: TcpSession) {
        val finPacket = Ipv4PacketUtils.buildIpv4TcpPacket(
            srcIp = session.remoteIp,
            dstIp = session.clientIp,
            srcPort = session.key.dstPort,
            dstPort = session.key.srcPort,
            seq = session.serverSeq,
            ack = session.clientSeq,
            flags = Ipv4PacketUtils.TCP_FIN or Ipv4PacketUtils.TCP_ACK,
        )
        session.serverSeq = (session.serverSeq + 1L) and 0xFFFFFFFFL
        writeToTun(finPacket)
    }

    private fun resetAndCloseOnSelector(session: TcpSession, incomingPayloadLen: Int) {
        val ackVal = (session.clientSeq + incomingPayloadLen.toLong()) and 0xFFFFFFFFL
        val rstPacket = Ipv4PacketUtils.buildIpv4TcpPacket(
            srcIp = session.remoteIp,
            dstIp = session.clientIp,
            srcPort = session.key.dstPort,
            dstPort = session.key.srcPort,
            seq = session.serverSeq,
            ack = ackVal,
            flags = Ipv4PacketUtils.TCP_RST or Ipv4PacketUtils.TCP_ACK,
        )
        writeToTun(rstPacket)
        sessions.remove(session.key, session)
        closeSessionResources(session)
    }

    private fun sendStatelessRst(
        clientIp: ByteArray,
        remoteIp: ByteArray,
        clientPort: Int,
        remotePort: Int,
        incomingSeq: Long,
        incomingAck: Long,
        hasAck: Boolean,
        payloadLen: Int,
    ) {
        val outSeq = if (hasAck) incomingAck else 0L
        val outAck = (incomingSeq + maxOf(1, payloadLen).toLong()) and 0xFFFFFFFFL
        val rst = Ipv4PacketUtils.buildIpv4TcpPacket(
            srcIp = remoteIp,
            dstIp = clientIp,
            srcPort = remotePort,
            dstPort = clientPort,
            seq = outSeq,
            ack = outAck,
            flags = Ipv4PacketUtils.TCP_RST or Ipv4PacketUtils.TCP_ACK,
        )
        writeToTun(rst)
    }

    private fun reapExpiredSessions(nowMs: Long) {
        val expired = sessions.values.filter { session ->
            val timeout = when (session.state) {
                TcpState.CONNECTING -> CONNECT_TIMEOUT_MS
                TcpState.FIN_WAIT -> FIN_WAIT_TIMEOUT_MS
                else -> SESSION_IDLE_TIMEOUT_MS
            }
            (nowMs - session.lastActiveMs) > timeout
        }
        for (session in expired) {
            if (session.state == TcpState.CONNECTING) {
                resetAndCloseOnSelector(session, 0)
            } else {
                sessions.remove(session.key, session)
                closeSessionResources(session)
            }
        }
    }

    private fun evictOldestSession() {
        val oldest = sessions.values.minByOrNull { it.lastActiveMs } ?: return
        sessions.remove(oldest.key, oldest)
        closeSessionResources(oldest)
    }

    private fun closeSessionResources(session: TcpSession) {
        session.state = TcpState.CLOSED
        session.pendingWrites.clear()
        runCatching { session.selectionKey?.cancel() }
        session.selectionKey = null
        runCatching { session.channel?.close() }
        session.channel = null
    }

    companion object {
        private const val TAG = "LocalTcpForwarder"
        private const val TCP_MSS = 1_360
        private const val MAX_TLS_HELLO_BUFFER = 4_096
        private const val MAX_SESSIONS = 512
        private const val SELECT_TIMEOUT_MS = 1_000L
        private const val REAP_INTERVAL_MS = 5_000L
        private const val CONNECT_TIMEOUT_MS = 6_000L
        private const val FIN_WAIT_TIMEOUT_MS = 5_000L
        private const val SESSION_IDLE_TIMEOUT_MS = 60_000L
    }
}
