package io.github.mizulabs.suimon.vpn.forwarder

import io.github.mizulabs.suimon.vpn.LocalDnsSinkhole
import java.net.InetAddress

object Ipv4PacketUtils {

    const val PROTOCOL_TCP = 6
    const val PROTOCOL_UDP = 17
    const val IPV4_HEADER_LEN = 20
    const val UDP_HEADER_LEN = 8
    const val TCP_BASE_HEADER_LEN = 20

    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10

    fun readUInt16(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
    }

    fun readUInt32(buf: ByteArray, offset: Int): Long {
        return ((buf[offset].toLong() and 0xFF) shl 24) or
            ((buf[offset + 1].toLong() and 0xFF) shl 16) or
            ((buf[offset + 2].toLong() and 0xFF) shl 8) or
            (buf[offset + 3].toLong() and 0xFF)
    }

    fun readInt32(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 24) or
            ((buf[offset + 1].toInt() and 0xFF) shl 16) or
            ((buf[offset + 2].toInt() and 0xFF) shl 8) or
            (buf[offset + 3].toInt() and 0xFF)
    }

    fun writeUInt16(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 1] = (value and 0xFF).toByte()
    }

    fun writeUInt32(buf: ByteArray, offset: Int, value: Long) {
        buf[offset] = ((value ushr 24) and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        buf[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 3] = (value and 0xFF).toByte()
    }

    fun ipBytesToInetAddress(ipBytes: ByteArray): InetAddress {
        return InetAddress.getByAddress(ipBytes)
    }

    fun buildIpv4UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        payloadLength: Int = payload.size,
    ): ByteArray {
        val totalLength = IPV4_HEADER_LEN + UDP_HEADER_LEN + payloadLength
        val out = ByteArray(totalLength)
        buildIpv4UdpPacketInto(srcIp, dstIp, srcPort, dstPort, payload, payloadLength, out)
        return out
    }

    /**
     * Zero-allocation IPv4 UDP packet builder writing into caller-owned [out].
     * Returns total packet length in bytes.
     */
    fun buildIpv4UdpPacketInto(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        payloadLength: Int = payload.size,
        out: ByteArray,
    ): Int {
        val udpLength = UDP_HEADER_LEN + payloadLength
        val totalLength = IPV4_HEADER_LEN + udpLength

        out[0] = 0x45
        out[1] = 0
        writeUInt16(out, 2, totalLength)
        out[4] = 0
        out[5] = 0
        writeUInt16(out, 6, 0x4000)
        out[8] = 64
        out[9] = PROTOCOL_UDP.toByte()
        out[10] = 0
        out[11] = 0
        System.arraycopy(srcIp, 0, out, 12, 4)
        System.arraycopy(dstIp, 0, out, 16, 4)
        writeUInt16(out, 10, LocalDnsSinkhole.computeIpv4Checksum(out, IPV4_HEADER_LEN))

        writeUInt16(out, IPV4_HEADER_LEN, srcPort)
        writeUInt16(out, IPV4_HEADER_LEN + 2, dstPort)
        writeUInt16(out, IPV4_HEADER_LEN + 4, udpLength)
        writeUInt16(out, IPV4_HEADER_LEN + 6, 0) // Optional for IPv4 UDP

        if (payloadLength > 0) {
            System.arraycopy(payload, 0, out, IPV4_HEADER_LEN + UDP_HEADER_LEN, payloadLength)
        }
        return totalLength
    }

    fun buildIpv4TcpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        windowSize: Int = 65_535,
        mssOption: Int? = null,
        payload: ByteArray? = null,
        payloadLength: Int = payload?.size ?: 0,
    ): ByteArray {
        val optionsLen = if (mssOption != null) 4 else 0
        val totalLength = IPV4_HEADER_LEN + TCP_BASE_HEADER_LEN + optionsLen + payloadLength
        val out = ByteArray(totalLength)
        buildIpv4TcpPacketInto(
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            seq = seq,
            ack = ack,
            flags = flags,
            windowSize = windowSize,
            mssOption = mssOption,
            payload = payload,
            payloadLength = payloadLength,
            out = out,
        )
        return out
    }

    /**
     * Zero-allocation IPv4 TCP packet builder writing into caller-owned [out].
     * Returns total packet length in bytes.
     */
    fun buildIpv4TcpPacketInto(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        windowSize: Int = 65_535,
        mssOption: Int? = null,
        payload: ByteArray? = null,
        payloadLength: Int = payload?.size ?: 0,
        out: ByteArray,
    ): Int {
        val optionsLen = if (mssOption != null) 4 else 0
        val tcpHeaderLen = TCP_BASE_HEADER_LEN + optionsLen
        val tcpTotalLen = tcpHeaderLen + payloadLength
        val totalLength = IPV4_HEADER_LEN + tcpTotalLen

        // IPv4 Header
        out[0] = 0x45
        out[1] = 0
        writeUInt16(out, 2, totalLength)
        out[4] = 0
        out[5] = 0
        writeUInt16(out, 6, 0x4000)
        out[8] = 64
        out[9] = PROTOCOL_TCP.toByte()
        out[10] = 0
        out[11] = 0
        System.arraycopy(srcIp, 0, out, 12, 4)
        System.arraycopy(dstIp, 0, out, 16, 4)
        writeUInt16(out, 10, LocalDnsSinkhole.computeIpv4Checksum(out, IPV4_HEADER_LEN))

        // TCP Header
        val tcpOffset = IPV4_HEADER_LEN
        writeUInt16(out, tcpOffset, srcPort)
        writeUInt16(out, tcpOffset + 2, dstPort)
        writeUInt32(out, tcpOffset + 4, seq)
        writeUInt32(out, tcpOffset + 8, ack)
        out[tcpOffset + 12] = ((tcpHeaderLen / 4) shl 4).toByte()
        out[tcpOffset + 13] = (flags and 0xFF).toByte()
        writeUInt16(out, tcpOffset + 14, windowSize.coerceIn(0, 65_535))
        writeUInt16(out, tcpOffset + 16, 0) // Checksum placeholder
        writeUInt16(out, tcpOffset + 18, 0) // Urgent pointer

        if (mssOption != null) {
            out[tcpOffset + 20] = 0x02 // Kind = MSS
            out[tcpOffset + 21] = 0x04 // Length = 4
            writeUInt16(out, tcpOffset + 22, mssOption)
        }

        if (payload != null && payloadLength > 0) {
            System.arraycopy(payload, 0, out, tcpOffset + tcpHeaderLen, payloadLength)
        }

        val tcpChecksum = computeIpv4TcpChecksum(out, tcpOffset, tcpTotalLen)
        writeUInt16(out, tcpOffset + 16, tcpChecksum)
        return totalLength
    }

    fun computeIpv4TcpChecksum(packet: ByteArray, tcpOffset: Int, tcpTotalLen: Int): Int {
        var sum = 0L
        // Pseudo-header: srcIp (4B) + dstIp (4B) + protocol (6) + tcpTotalLen
        sum += sumWords(packet, 12, 8)
        sum += PROTOCOL_TCP.toLong()
        sum += tcpTotalLen.toLong()
        // TCP header + payload
        sum += sumWords(packet, tcpOffset, tcpTotalLen)
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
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
}
