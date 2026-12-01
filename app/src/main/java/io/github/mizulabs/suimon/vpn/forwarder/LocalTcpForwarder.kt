package io.github.mizulabs.suimon.vpn.forwarder

import android.os.SystemClock
import android.util.Log
import io.github.mizulabs.suimon.vpn.DnsPacketCodec
import io.github.mizulabs.suimon.vpn.PacketInspector
import io.github.mizulabs.suimon.vpn.TcpRstRateLimiter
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
 * Battery-optimized, single-thread NIO [Selector] IPv4 TCP forwarder.
 *
 * - Blocks infinitely in kernel `Selector.select()` when idle (`sessions.isEmpty()`) for 0% idle CPU.
 * - When sessions are active, computes exact deadline timeout to the soonest expiring session rather
 *   than polling every second.
 * - Reuses a single pre-allocated [ByteBuffer] and TX packet [ByteArray] on the selector thread
 *   (zero per-packet TX allocations).
 * - Applies [TcpRstRateLimiter] to stateless/blocked RST replies to stop aggressive retry storms.
 */
class LocalTcpForwarder(
    @Suppress("UNUSED_PARAMETER") scope: CoroutineScope,
    private val protectSocket: (Socket) -> Boolean,
    private val writeToTun: (ByteArray, Int) -> Unit,
    private val rstRateLimiter: TcpRstRateLimiter = TcpRstRateLimiter(),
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
        var lastActiveMs: Long = SystemClock.elapsedRealtime(),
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

    @Volatile
    private var selector: Selector = Selector.open()

    // Reusable single-thread selector TX buffer (IPv4 20B + TCP 24B + MSS 1360B = 1404B)
    private val txPacketBuf = ByteArray(Ipv4PacketUtils.IPV4_HEADER_LEN + Ipv4PacketUtils.TCP_BASE_HEADER_LEN + 4 + TCP_MSS)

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
                resetAndCloseOnSelector(session, 0, rateLimit = false)
            }
        }
    }

    fun resetAllSessions() {
        if (!running.get()) return
        enqueue {
            val all = sessions.values.toList()
            for (session in all) {
                resetAndCloseOnSelector(session, 0, rateLimit = false)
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
        var consecutiveZeroSelects = 0

        try {
            while (running.get() && selector.isOpen) {
                drainPendingTasks()
                if (!running.get()) break

                val currentSelector = selector
                var wasBlockingSelect = false
                var selectTimeoutMs = 0L
                val selectStartNs = System.nanoTime()

                val readyCount = try {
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

                if (readyCount > 0) {
                    consecutiveZeroSelects = 0
                    val iter = currentSelector.selectedKeys().iterator()
                    while (iter.hasNext()) {
                        val selKey = iter.next()
                        iter.remove()
                        if (!selKey.isValid) continue
                        val session = selKey.attachment() as? TcpSession
                        if (session == null) {
                            runCatching { selKey.cancel() }
                            continue
                        }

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
                            resetAndCloseOnSelector(session, 0, rateLimit = true)
                        }
                    }
                } else if (!hadPendingWakeup &&
                    selectElapsedNs < SPIN_THRESHOLD_NS &&
                    (wasBlockingSelect || selectTimeoutMs >= SPIN_MIN_TIMEOUT_MS)
                ) {
                    // Netty-style Zero-Selected-Keys Spin Detector:
                    // Protects against Android/Linux epoll returning 0 immediately in a tight loop.
                    consecutiveZeroSelects++
                    if (consecutiveZeroSelects >= MAX_ZERO_SELECT_SPINS) {
                        Log.w(
                            TAG,
                            "Detected NIO TCP Selector spin ($consecutiveZeroSelects zero-selects < 5ms); rebuilding selector",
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
                Log.w(TAG, "Selector loop stopped unexpectedly: ${e.message}")
            }
        } finally {
            val all = sessions.values.toList()
            sessions.clear()
            all.forEach { closeSessionResources(it) }
            runCatching { selector.close() }
        }
    }

    private fun rebuildSelectorOnLoop(): Boolean {
        val oldSelector = selector
        val newSelector = runCatching { Selector.open() }.getOrNull() ?: return false
        var migrated = 0
        for (session in sessions.values.toList()) {
            val ch = session.channel
            val oldKey = session.selectionKey
            if (ch == null || !ch.isOpen || oldKey == null || !oldKey.isValid) {
                detachChannelOnSelector(session)
                continue
            }
            val ops = runCatching { oldKey.interestOps() }.getOrDefault(0)
            runCatching { oldKey.cancel() }
            if (ops == 0) {
                detachChannelOnSelector(session)
                continue
            }
            val newKey = runCatching { ch.register(newSelector, ops, session) }.getOrNull()
            if (newKey != null) {
                session.selectionKey = newKey
                migrated++
            } else {
                resetAndCloseOnSelector(session, 0, rateLimit = false)
            }
        }
        selector = newSelector
        runCatching { oldSelector.close() }
        Log.i(TAG, "Rebuilt TCP NIO Selector cleanly (migrated $migrated channels)")
        return true
    }

    private fun computeNextExpiryTimeoutMs(nowMs: Long): Long {
        var soonestRemaining = Long.MAX_VALUE
        for (session in sessions.values) {
            val timeout = when (session.state) {
                TcpState.CONNECTING -> CONNECT_TIMEOUT_MS
                TcpState.FIN_WAIT -> FIN_WAIT_TIMEOUT_MS
                else -> SESSION_IDLE_TIMEOUT_MS
            }
            val remaining = (session.lastActiveMs + timeout) - nowMs
            if (remaining < soonestRemaining) {
                soonestRemaining = remaining
            }
        }
        return if (soonestRemaining == Long.MAX_VALUE) 0L else soonestRemaining.coerceAtLeast(0L)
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
            if (!isFin && rstRateLimiter.allowIpv4Target(key.dstIpInt, key.dstPort)) {
                sendStatelessRst(srcIp, dstIp, key.srcPort, key.dstPort, incomingSeq, incomingAck, isAck, payloadLen)
            }
            return
        }

        if (session.state != TcpState.FIN_WAIT) {
            session.lastActiveMs = SystemClock.elapsedRealtime()
        }

        if (payload != null && payloadLen > 0) {
            val seqDiff = (incomingSeq - session.clientSeq).toInt()
            if (seqDiff == 0) {
                session.clientSeq = (session.clientSeq + payloadLen.toLong()) and 0xFFFFFFFFL

                if (!session.sniResolved && key.dstPort == 443) {
                    val blocked = inspectAndBufferTlsClientHello(session, payload, enforceFilter = isFilterActiveProvider())
                    if (blocked) {
                        resetAndCloseOnSelector(session, 0, rateLimit = true)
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
                resetAndCloseOnSelector(session, 0, rateLimit = true)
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
            resetAndCloseOnSelector(session, 0, rateLimit = true)
        }
    }

    private fun handleConnectable(session: TcpSession, selKey: SelectionKey) {
        val ch = session.channel ?: run {
            resetAndCloseOnSelector(session, 0, rateLimit = true)
            return
        }
        if (!ch.finishConnect()) return
        completeHandshake(session)
        val hasPendingWrite = session.pendingWrites.any { it.hasRemaining() }
        val ops = if (hasPendingWrite) {
            SelectionKey.OP_READ or SelectionKey.OP_WRITE
        } else {
            SelectionKey.OP_READ
        }
        selKey.interestOps(ops)
    }

    private fun completeHandshake(session: TcpSession) {
        session.state = TcpState.ESTABLISHED
        session.lastActiveMs = SystemClock.elapsedRealtime()
        val len = Ipv4PacketUtils.buildIpv4TcpPacketInto(
            srcIp = session.remoteIp,
            dstIp = session.clientIp,
            srcPort = session.key.dstPort,
            dstPort = session.key.srcPort,
            seq = session.serverSeq,
            ack = session.clientSeq,
            flags = Ipv4PacketUtils.TCP_SYN or Ipv4PacketUtils.TCP_ACK,
            mssOption = TCP_MSS,
            out = txPacketBuf,
        )
        session.serverSeq = (session.serverSeq + 1L) and 0xFFFFFFFFL
        writeToTun(txPacketBuf, len)
    }

    private fun handleWritable(session: TcpSession, selKey: SelectionKey) {
        val ch = session.channel ?: run {
            detachChannelOnSelector(session)
            return
        }
        while (session.pendingWrites.isNotEmpty()) {
            val head = session.pendingWrites.peekFirst() ?: break
            if (!head.hasRemaining()) {
                session.pendingWrites.pollFirst()
                continue
            }
            val written = ch.write(head)
            if (written > 0) {
                session.lastActiveMs = SystemClock.elapsedRealtime()
            }
            if (head.hasRemaining()) {
                // Socket send buffer full; keep OP_WRITE armed until kernel drains it
                return
            }
            session.pendingWrites.pollFirst()
        }
        // All buffered data written — immediately clear OP_WRITE so selector never spins on writable!
        if (selKey.isValid) {
            val currentOps = selKey.interestOps()
            if ((currentOps and SelectionKey.OP_WRITE) != 0) {
                selKey.interestOps(currentOps and SelectionKey.OP_WRITE.inv())
            }
        }
    }

    private fun handleReadable(session: TcpSession, selKey: SelectionKey, readBuf: ByteBuffer) {
        val ch = session.channel ?: run {
            detachChannelOnSelector(session)
            return
        }
        // Read up to 8 chunks per selector turn to balance throughput and fairness across sessions
        repeat(8) {
            readBuf.clear()
            val n = ch.read(readBuf)
            if (n < 0) {
                // Remote EOF: send FIN+ACK, then IMMEDIATELY cancel key & close channel!
                // Never leave an EOF SocketChannel registered with interestOps(0), because Linux
                // epoll always fires EPOLLHUP/EPOLLERR unconditionally and causes a 100%-CPU spin.
                session.state = TcpState.FIN_WAIT
                session.lastActiveMs = SystemClock.elapsedRealtime()
                sendFinAck(session)
                detachChannelOnSelector(session)
                return
            }
            if (n == 0) return

            session.lastActiveMs = SystemClock.elapsedRealtime()
            val len = Ipv4PacketUtils.buildIpv4TcpPacketInto(
                srcIp = session.remoteIp,
                dstIp = session.clientIp,
                srcPort = session.key.dstPort,
                dstPort = session.key.srcPort,
                seq = session.serverSeq,
                ack = session.clientSeq,
                flags = Ipv4PacketUtils.TCP_PSH or Ipv4PacketUtils.TCP_ACK,
                payload = readBuf.array(),
                payloadLength = n,
                out = txPacketBuf,
            )
            session.serverSeq = (session.serverSeq + n.toLong()) and 0xFFFFFFFFL
            writeToTun(txPacketBuf, len)
        }
    }

    private fun queueWriteToRemote(session: TcpSession, data: ByteArray) {
        if (data.isEmpty()) return
        if (session.state == TcpState.CLOSED || session.state == TcpState.FIN_WAIT) return

        val buf = ByteBuffer.wrap(data)
        val ch = session.channel
        val selKey = session.selectionKey

        // Fast path: write immediately on ESTABLISHED sockets when queue is empty so OP_WRITE
        // only gets armed when the kernel send buffer actually pushes back (buf.hasRemaining()).
        if (session.state == TcpState.ESTABLISHED &&
            session.pendingWrites.isEmpty() &&
            ch != null && ch.isOpen
        ) {
            try {
                ch.write(buf)
                if (!buf.hasRemaining()) {
                    return
                }
            } catch (e: Exception) {
                Log.d(TAG, "TCP direct write :${session.key.dstPort} failed: ${e.message}")
                resetAndCloseOnSelector(session, 0, rateLimit = true)
                return
            }
        }

        if (!buf.hasRemaining()) return
        session.pendingWrites.addLast(buf)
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
        val len = Ipv4PacketUtils.buildIpv4TcpPacketInto(
            srcIp = session.remoteIp,
            dstIp = session.clientIp,
            srcPort = session.key.dstPort,
            dstPort = session.key.srcPort,
            seq = session.serverSeq,
            ack = session.clientSeq,
            flags = Ipv4PacketUtils.TCP_ACK,
            out = txPacketBuf,
        )
        writeToTun(txPacketBuf, len)
    }

    private fun sendFinAck(session: TcpSession) {
        val len = Ipv4PacketUtils.buildIpv4TcpPacketInto(
            srcIp = session.remoteIp,
            dstIp = session.clientIp,
            srcPort = session.key.dstPort,
            dstPort = session.key.srcPort,
            seq = session.serverSeq,
            ack = session.clientSeq,
            flags = Ipv4PacketUtils.TCP_FIN or Ipv4PacketUtils.TCP_ACK,
            out = txPacketBuf,
        )
        session.serverSeq = (session.serverSeq + 1L) and 0xFFFFFFFFL
        writeToTun(txPacketBuf, len)
    }

    private fun resetAndCloseOnSelector(
        session: TcpSession,
        incomingPayloadLen: Int,
        rateLimit: Boolean,
    ) {
        if (!rateLimit || rstRateLimiter.allowIpv4Target(session.key.dstIpInt, session.key.dstPort)) {
            val ackVal = (session.clientSeq + incomingPayloadLen.toLong()) and 0xFFFFFFFFL
            val len = Ipv4PacketUtils.buildIpv4TcpPacketInto(
                srcIp = session.remoteIp,
                dstIp = session.clientIp,
                srcPort = session.key.dstPort,
                dstPort = session.key.srcPort,
                seq = session.serverSeq,
                ack = ackVal,
                flags = Ipv4PacketUtils.TCP_RST or Ipv4PacketUtils.TCP_ACK,
                out = txPacketBuf,
            )
            writeToTun(txPacketBuf, len)
        }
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
        val len = Ipv4PacketUtils.buildIpv4TcpPacketInto(
            srcIp = remoteIp,
            dstIp = clientIp,
            srcPort = remotePort,
            dstPort = clientPort,
            seq = outSeq,
            ack = outAck,
            flags = Ipv4PacketUtils.TCP_RST or Ipv4PacketUtils.TCP_ACK,
            out = txPacketBuf,
        )
        writeToTun(txPacketBuf, len)
    }

    private fun reapExpiredSessions(nowMs: Long) {
        val iter = sessions.entries.iterator()
        while (iter.hasNext()) {
            val session = iter.next().value
            val timeout = when (session.state) {
                TcpState.CONNECTING -> CONNECT_TIMEOUT_MS
                TcpState.FIN_WAIT -> FIN_WAIT_TIMEOUT_MS
                else -> SESSION_IDLE_TIMEOUT_MS
            }
            if ((nowMs - session.lastActiveMs) >= timeout) {
                iter.remove()
                if (session.state == TcpState.CONNECTING &&
                    rstRateLimiter.allowIpv4Target(session.key.dstIpInt, session.key.dstPort)
                ) {
                    val len = Ipv4PacketUtils.buildIpv4TcpPacketInto(
                        srcIp = session.remoteIp,
                        dstIp = session.clientIp,
                        srcPort = session.key.dstPort,
                        dstPort = session.key.srcPort,
                        seq = session.serverSeq,
                        ack = session.clientSeq,
                        flags = Ipv4PacketUtils.TCP_RST or Ipv4PacketUtils.TCP_ACK,
                        out = txPacketBuf,
                    )
                    writeToTun(txPacketBuf, len)
                }
                closeSessionResources(session)
            }
        }
    }

    private fun evictOldestSession() {
        val oldest = sessions.values.minByOrNull { it.lastActiveMs } ?: return
        sessions.remove(oldest.key, oldest)
        closeSessionResources(oldest)
    }

    private fun detachChannelOnSelector(session: TcpSession) {
        session.pendingWrites.clear()
        runCatching { session.selectionKey?.cancel() }
        session.selectionKey = null
        runCatching { session.channel?.close() }
        session.channel = null
    }

    private fun closeSessionResources(session: TcpSession) {
        session.state = TcpState.CLOSED
        detachChannelOnSelector(session)
    }

    companion object {
        private const val TAG = "LocalTcpForwarder"
        private const val TCP_MSS = 1_360
        private const val MAX_TLS_HELLO_BUFFER = 4_096
        private const val MAX_SESSIONS = 512
        private const val CONNECT_TIMEOUT_MS = 6_000L
        private const val FIN_WAIT_TIMEOUT_MS = 5_000L
        private const val SESSION_IDLE_TIMEOUT_MS = 60_000L
        private const val SPIN_THRESHOLD_NS = 5_000_000L
        private const val SPIN_MIN_TIMEOUT_MS = 5L
        private const val MAX_ZERO_SELECT_SPINS = 10
    }
}
