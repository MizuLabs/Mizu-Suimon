package io.github.mizulabs.suimon.vpn

/**
 * Constructs valid IPv4 and IPv6 TCP RST/ACK response packets so blocked TCP connections
 * (DoH on 443, DoT on 853, TCP DNS on 53, or blocked TLS SNI on 443) terminate immediately
 * without stalling browser sockets.
 */
object TcpResetBuilder {

    private const val IP_PROTOCOL_TCP = 6
    private const val IPV4_HEADER_LEN = 20
    private const val IPV6_HEADER_LEN = 40
    private const val TCP_HEADER_LEN = 20
    private const val TCP_FLAG_SYN = 0x02
    private const val TCP_FLAG_RST = 0x04
    private const val TCP_FLAG_ACK = 0x10

    const val IPV4_RST_PACKET_LEN = IPV4_HEADER_LEN + TCP_HEADER_LEN
    const val IPV6_RST_PACKET_LEN = IPV6_HEADER_LEN + TCP_HEADER_LEN

    fun buildTcpReset(packet: ByteArray, length: Int): ByteArray? {
        if (length < IPV4_HEADER_LEN + TCP_HEADER_LEN) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> {
                val out = ByteArray(IPV4_RST_PACKET_LEN)
                if (buildIpv4TcpResetInto(packet, length, out) > 0) out else null
            }
            6 -> {
                val out = ByteArray(IPV6_RST_PACKET_LEN)
                if (buildIpv6TcpResetInto(packet, length, out) > 0) out else null
            }
            else -> null
        }
    }

    /**
     * Zero-allocation TCP RST builder writing directly into caller-owned [outBuf]
     * (must be at least [IPV6_RST_PACKET_LEN] = 60 bytes). Returns packet length or 0 if invalid.
     */
    fun buildTcpResetInto(packet: ByteArray, length: Int, outBuf: ByteArray): Int {
        if (length < IPV4_HEADER_LEN + TCP_HEADER_LEN || outBuf.size < IPV6_RST_PACKET_LEN) return 0
        val version = (packet[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> buildIpv4TcpResetInto(packet, length, outBuf)
            6 -> buildIpv6TcpResetInto(packet, length, outBuf)
            else -> 0
        }
    }

    private fun buildIpv4TcpResetInto(packet: ByteArray, length: Int, out: ByteArray): Int {
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < IPV4_HEADER_LEN || length < ihl + TCP_HEADER_LEN) return 0
        if ((packet[9].toInt() and 0xFF) != IP_PROTOCOL_TCP) return 0

        val tcpHeaderLen = ((packet[ihl + 12].toInt() ushr 4) and 0x0F) * 4
        if (tcpHeaderLen < TCP_HEADER_LEN || length < ihl + tcpHeaderLen) return 0

        val incomingFlags = packet[ihl + 13].toInt() and 0xFF
        if ((incomingFlags and TCP_FLAG_RST) != 0) return 0

        val incomingSeq = readUInt32(packet, ihl + 4)
        val incomingAck = readUInt32(packet, ihl + 8)
        val tcpPayloadLen = (length - ihl - tcpHeaderLen).coerceAtLeast(0)

        // Zero-fill header area so reused buffers never leak stale bytes
        for (i in 0 until IPV4_RST_PACKET_LEN) out[i] = 0

        // IPv4 Header
        out[0] = 0x45
        writeUInt16(out, 2, IPV4_RST_PACKET_LEN)
        writeUInt16(out, 6, 0x4000) // DF
        out[8] = 64 // TTL
        out[9] = IP_PROTOCOL_TCP.toByte()
        // Swap src and dst IPv4
        System.arraycopy(packet, 16, out, 12, 4)
        System.arraycopy(packet, 12, out, 16, 4)
        writeUInt16(out, 10, LocalDnsSinkhole.computeIpv4Checksum(out, IPV4_HEADER_LEN))

        // TCP Header
        populateTcpResetHeader(
            out = out,
            tcpOffset = IPV4_HEADER_LEN,
            srcPort = readUInt16(packet, ihl + 2),
            dstPort = readUInt16(packet, ihl),
            incomingSeq = incomingSeq,
            incomingAck = incomingAck,
            incomingFlags = incomingFlags,
            tcpPayloadLen = tcpPayloadLen,
        )

        val tcpChecksum = computeIpv4TcpChecksum(out, IPV4_HEADER_LEN, TCP_HEADER_LEN)
        writeUInt16(out, IPV4_HEADER_LEN + 16, tcpChecksum)
        return IPV4_RST_PACKET_LEN
    }

    private fun buildIpv6TcpResetInto(packet: ByteArray, length: Int, out: ByteArray): Int {
        if (length < IPV6_HEADER_LEN + TCP_HEADER_LEN) return 0
        if ((packet[6].toInt() and 0xFF) != IP_PROTOCOL_TCP) return 0

        val tcpHeaderLen = ((packet[IPV6_HEADER_LEN + 12].toInt() ushr 4) and 0x0F) * 4
        if (tcpHeaderLen < TCP_HEADER_LEN || length < IPV6_HEADER_LEN + tcpHeaderLen) return 0

        val incomingFlags = packet[IPV6_HEADER_LEN + 13].toInt() and 0xFF
        if ((incomingFlags and TCP_FLAG_RST) != 0) return 0

        val incomingSeq = readUInt32(packet, IPV6_HEADER_LEN + 4)
        val incomingAck = readUInt32(packet, IPV6_HEADER_LEN + 8)
        val tcpPayloadLen = (length - IPV6_HEADER_LEN - tcpHeaderLen).coerceAtLeast(0)

        for (i in 0 until IPV6_RST_PACKET_LEN) out[i] = 0

        // IPv6 Header
        out[0] = 0x60 // Version 6
        writeUInt16(out, 4, TCP_HEADER_LEN) // Payload length
        out[6] = IP_PROTOCOL_TCP.toByte() // Next header = TCP
        out[7] = 64 // Hop limit
        // Swap src (8..23) and dst (24..39)
        System.arraycopy(packet, 24, out, 8, 16)
        System.arraycopy(packet, 8, out, 24, 16)

        populateTcpResetHeader(
            out = out,
            tcpOffset = IPV6_HEADER_LEN,
            srcPort = readUInt16(packet, IPV6_HEADER_LEN + 2),
            dstPort = readUInt16(packet, IPV6_HEADER_LEN),
            incomingSeq = incomingSeq,
            incomingAck = incomingAck,
            incomingFlags = incomingFlags,
            tcpPayloadLen = tcpPayloadLen,
        )

        val tcpChecksum = computeIpv6TcpChecksum(out, IPV6_HEADER_LEN, TCP_HEADER_LEN)
        writeUInt16(out, IPV6_HEADER_LEN + 16, tcpChecksum)
        return IPV6_RST_PACKET_LEN
    }

    private fun populateTcpResetHeader(
        out: ByteArray,
        tcpOffset: Int,
        srcPort: Int,
        dstPort: Int,
        incomingSeq: Long,
        incomingAck: Long,
        incomingFlags: Int,
        tcpPayloadLen: Int,
    ) {
        val hasAck = (incomingFlags and TCP_FLAG_ACK) != 0
        val hasSyn = (incomingFlags and TCP_FLAG_SYN) != 0

        val outSeq = if (hasAck) incomingAck else 0L
        val ackIncrement = when {
            tcpPayloadLen > 0 -> tcpPayloadLen.toLong()
            hasSyn -> 1L
            else -> 1L
        }
        val outAck = (incomingSeq + ackIncrement) and 0xFFFFFFFFL

        writeUInt16(out, tcpOffset, srcPort)
        writeUInt16(out, tcpOffset + 2, dstPort)
        writeUInt32(out, tcpOffset + 4, outSeq)
        writeUInt32(out, tcpOffset + 8, outAck)
        out[tcpOffset + 12] = 0x50 // Data offset = 5 (20 bytes)
        out[tcpOffset + 13] = (TCP_FLAG_RST or TCP_FLAG_ACK).toByte()
        writeUInt16(out, tcpOffset + 14, 0) // Window size 0
        writeUInt16(out, tcpOffset + 16, 0) // Checksum placeholder
        writeUInt16(out, tcpOffset + 18, 0) // Urgent pointer
    }

    internal fun computeIpv4TcpChecksum(packet: ByteArray, tcpOffset: Int, tcpLength: Int): Int {
        var sum = 0L
        // Pseudo-header: src IP (12..15), dst IP (16..19), protocol (6), TCP length
        sum += sumWords(packet, 12, 8)
        sum += IP_PROTOCOL_TCP.toLong()
        sum += tcpLength.toLong()
        sum += sumWords(packet, tcpOffset, tcpLength)
        return foldChecksum(sum)
    }

    internal fun computeIpv6TcpChecksum(packet: ByteArray, tcpOffset: Int, tcpLength: Int): Int {
        var sum = 0L
        // Pseudo-header: src IPv6 (8..23), dst IPv6 (24..39), TCP length (32-bit), next header (6)
        sum += sumWords(packet, 8, 32)
        sum += (tcpLength ushr 16).toLong()
        sum += (tcpLength and 0xFFFF).toLong()
        sum += IP_PROTOCOL_TCP.toLong()
        sum += sumWords(packet, tcpOffset, tcpLength)
        return foldChecksum(sum)
    }

    private fun sumWords(buf: ByteArray, offset: Int, length: Int): Long {
        var sum = 0L
        var i = 0
        while (i + 1 < length) {
            val word = ((buf[offset + i].toInt() and 0xFF) shl 8) or (buf[offset + i + 1].toInt() and 0xFF)
            sum += word.toLong()
            i += 2
        }
        if (i < length) {
            sum += ((buf[offset + i].toInt() and 0xFF) shl 8).toLong()
        }
        return sum
    }

    private fun foldChecksum(initialSum: Long): Int {
        var sum = initialSum
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun readUInt16(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
    }

    private fun readUInt32(buf: ByteArray, offset: Int): Long {
        return ((buf[offset].toLong() and 0xFF) shl 24) or
            ((buf[offset + 1].toLong() and 0xFF) shl 16) or
            ((buf[offset + 2].toLong() and 0xFF) shl 8) or
            (buf[offset + 3].toLong() and 0xFF)
    }

    private fun writeUInt16(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 1] = (value and 0xFF).toByte()
    }

    private fun writeUInt32(buf: ByteArray, offset: Int, value: Long) {
        buf[offset] = ((value ushr 24) and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        buf[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 3] = (value and 0xFF).toByte()
    }
}
