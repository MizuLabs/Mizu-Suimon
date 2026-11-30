package io.github.mizulabs.suimon.vpn

/**
 * Pure IPv4/UDP/DNS packet codec used by Force Custom DNS mode.
 */
object DnsPacketCodec {

    private const val IP_PROTOCOL_UDP = 17
    private const val DNS_PORT = 53
    private const val IPV4_HEADER_LEN = 20
    private const val UDP_HEADER_LEN = 8
    private const val DNS_HEADER_LEN = 12

    data class ParsedDnsQuery(
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcPort: Int,
        val dstPort: Int,
        val dnsPayload: ByteArray,
        val qname: String?,
    )

    fun parseIpv4UdpDnsQuery(packet: ByteArray, length: Int): ParsedDnsQuery? {
        if (length < IPV4_HEADER_LEN + UDP_HEADER_LEN + DNS_HEADER_LEN) return null

        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null

        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < IPV4_HEADER_LEN || length < ihl + UDP_HEADER_LEN + DNS_HEADER_LEN) return null

        val protocol = packet[9].toInt() and 0xFF
        if (protocol != IP_PROTOCOL_UDP) return null

        val srcPort = readUInt16(packet, ihl)
        val dstPort = readUInt16(packet, ihl + 2)
        if (dstPort != DNS_PORT) return null

        val udpLength = readUInt16(packet, ihl + 4)
        val dnsOffset = ihl + UDP_HEADER_LEN
        val maxAvailableDnsLen = length - dnsOffset
        val dnsLength = if (udpLength >= UDP_HEADER_LEN + DNS_HEADER_LEN) {
            minOf(udpLength - UDP_HEADER_LEN, maxAvailableDnsLen)
        } else {
            maxAvailableDnsLen
        }
        if (dnsLength < DNS_HEADER_LEN) return null

        // QR bit must be 0 (DNS query)
        val flagsHi = packet[dnsOffset + 2].toInt() and 0xFF
        if ((flagsHi and 0x80) != 0) return null

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        val dnsPayload = packet.copyOfRange(dnsOffset, dnsOffset + dnsLength)
        val qname = extractQname(dnsPayload)

        return ParsedDnsQuery(
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            dnsPayload = dnsPayload,
            qname = qname,
        )
    }

    fun extractQname(dnsPayload: ByteArray): String? {
        if (dnsPayload.size <= DNS_HEADER_LEN) return null
        val qdCount = readUInt16(dnsPayload, 4)
        if (qdCount <= 0) return null

        val labels = mutableListOf<String>()
        var offset = DNS_HEADER_LEN
        var safetySteps = 0

        while (offset < dnsPayload.size && safetySteps < 128) {
            safetySteps++
            val labelLen = dnsPayload[offset].toInt() and 0xFF
            if (labelLen == 0) {
                return if (labels.isEmpty()) null else labels.joinToString(".").lowercase()
            }
            // Reject compression pointers or invalid labels in question section
            if ((labelLen and 0xC0) != 0) return null
            offset++
            if (offset + labelLen > dnsPayload.size) return null
            labels.add(String(dnsPayload, offset, labelLen, Charsets.US_ASCII))
            offset += labelLen
        }
        return null
    }

    fun isDomainBlocked(qname: String?, blockedDomains: Set<String>): Boolean {
        if (qname.isNullOrBlank() || blockedDomains.isEmpty()) return false
        val normalized = qname.trim().lowercase().trim('.')
        if (normalized.isEmpty()) return false
        for (blocked in blockedDomains) {
            val cleanBlocked = blocked.trim().lowercase().trim('.')
            if (cleanBlocked.isEmpty()) continue
            if (normalized == cleanBlocked || normalized.endsWith(".$cleanBlocked")) {
                return true
            }
        }
        return false
    }

    fun buildIpv4UdpResponsePacket(
        query: ParsedDnsQuery,
        dnsResponsePayload: ByteArray,
    ): ByteArray {
        val udpLength = UDP_HEADER_LEN + dnsResponsePayload.size
        val totalLength = IPV4_HEADER_LEN + udpLength
        val out = ByteArray(totalLength)

        // IPv4 Header (20 bytes)
        out[0] = 0x45 // Version 4, IHL 5
        out[1] = 0x00 // DSCP/ECN
        writeUInt16(out, 2, totalLength)
        writeUInt16(out, 4, 0) // Identification
        writeUInt16(out, 6, 0x4000) // Don't Fragment
        out[8] = 64 // TTL
        out[9] = IP_PROTOCOL_UDP.toByte()
        // Header checksum computed after addresses are populated
        System.arraycopy(query.dstIp, 0, out, 12, 4) // Src IP = original Dst IP (10.215.173.2)
        System.arraycopy(query.srcIp, 0, out, 16, 4) // Dst IP = original Src IP (10.215.173.1)

        val ipChecksum = LocalDnsSinkhole.computeIpv4Checksum(out, IPV4_HEADER_LEN)
        writeUInt16(out, 10, ipChecksum)

        // UDP Header (8 bytes)
        writeUInt16(out, IPV4_HEADER_LEN, query.dstPort) // Src port = 53
        writeUInt16(out, IPV4_HEADER_LEN + 2, query.srcPort) // Dst port = client ephemeral port
        writeUInt16(out, IPV4_HEADER_LEN + 4, udpLength)
        writeUInt16(out, IPV4_HEADER_LEN + 6, 0) // UDP checksum = 0 (valid for IPv4)

        // DNS Payload
        System.arraycopy(dnsResponsePayload, 0, out, IPV4_HEADER_LEN + UDP_HEADER_LEN, dnsResponsePayload.size)
        return out
    }

    private fun readUInt16(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
    }

    private fun writeUInt16(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 1] = (value and 0xFF).toByte()
    }
}
