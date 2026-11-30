package io.github.mizulabs.suimon.vpn

/**
 * Lightweight RFC 1035-compliant local DNS sinkhole responder for IPv4 UDP port 53 queries.
 *
 * Properly strips trailing EDNS0/OPT records when zeroing ARCOUNT so Android's DnsResolver
 * and Chrome accept the NXDOMAIN immediately (in <1 ms) instead of discarding malformed packets
 * and hanging on blank pages.
 */
object LocalDnsSinkhole {

    private const val IP_PROTOCOL_UDP = 17
    private const val DNS_PORT = 53
    private const val IPV4_BASE_LEN = 20
    private const val UDP_HEADER_LEN = 8
    private const val DNS_HEADER_LEN = 12

    fun buildNxdomainResponse(packet: ByteArray, length: Int): ByteArray? {
        if (length < IPV4_BASE_LEN + UDP_HEADER_LEN + DNS_HEADER_LEN) return null

        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null

        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < IPV4_BASE_LEN || length < ihl + UDP_HEADER_LEN + DNS_HEADER_LEN) return null

        val protocol = packet[9].toInt() and 0xFF
        if (protocol != IP_PROTOCOL_UDP) return null

        val dstPort = readUInt16(packet, ihl + 2)
        if (dstPort != DNS_PORT) return null

        val dnsOffset = ihl + UDP_HEADER_LEN
        val dnsLength = length - dnsOffset
        if (dnsLength < DNS_HEADER_LEN) return null

        // Check QR bit (0 = query). Ignore responses.
        val dnsFlagsHi = packet[dnsOffset + 2].toInt() and 0xFF
        if ((dnsFlagsHi and 0x80) != 0) return null

        // Compute exact length of DNS Header + Question section (stripping EDNS0 OPT additional records)
        val qdCount = readUInt16(packet, dnsOffset + 4)
        val questionEndOffset = findQuestionSectionEnd(packet, dnsOffset + DNS_HEADER_LEN, dnsOffset + dnsLength, qdCount)
        val cleanDnsLen = (questionEndOffset - dnsOffset).coerceIn(DNS_HEADER_LEN, dnsLength)

        val udpLength = UDP_HEADER_LEN + cleanDnsLen
        val totalLength = IPV4_BASE_LEN + udpLength
        val response = ByteArray(totalLength)

        // Clean 20-byte IPv4 header
        response[0] = 0x45
        response[1] = 0x00
        writeUInt16(response, 2, totalLength)
        writeUInt16(response, 4, 0)
        writeUInt16(response, 6, 0x4000)
        response[8] = 64
        response[9] = IP_PROTOCOL_UDP.toByte()
        // Swap IPv4 source and destination
        System.arraycopy(packet, 16, response, 12, 4)
        System.arraycopy(packet, 12, response, 16, 4)
        writeUInt16(response, 10, computeIpv4Checksum(response, IPV4_BASE_LEN))

        // UDP header (swapped ports, updated UDP length, checksum=0 valid in IPv4)
        response[IPV4_BASE_LEN] = packet[ihl + 2]
        response[IPV4_BASE_LEN + 1] = packet[ihl + 3]
        response[IPV4_BASE_LEN + 2] = packet[ihl]
        response[IPV4_BASE_LEN + 3] = packet[ihl + 1]
        writeUInt16(response, IPV4_BASE_LEN + 4, udpLength)
        writeUInt16(response, IPV4_BASE_LEN + 6, 0)

        // Copy DNS Header + Question section only
        val outDnsOffset = IPV4_BASE_LEN + UDP_HEADER_LEN
        System.arraycopy(packet, dnsOffset, response, outDnsOffset, cleanDnsLen)

        // Set DNS flags: QR=1, keep OPCODE & RD; RA=1, RCODE=3 (NXDOMAIN)
        val rdBit = dnsFlagsHi and 0x01
        val opcodeBits = dnsFlagsHi and 0x78
        response[outDnsOffset + 2] = (0x80 or opcodeBits or rdBit).toByte()
        response[outDnsOffset + 3] = 0x83.toByte()

        // Zero ANCOUNT, NSCOUNT, ARCOUNT (leave QDCOUNT intact)
        for (i in 6 until 12) {
            response[outDnsOffset + i] = 0
        }

        return response
    }

    private fun findQuestionSectionEnd(buf: ByteArray, start: Int, limit: Int, qdCount: Int): Int {
        var pos = start
        val count = qdCount.coerceIn(0, 8)
        repeat(count) {
            var steps = 0
            while (pos < limit && steps < 128) {
                steps++
                val len = buf[pos].toInt() and 0xFF
                if (len == 0) {
                    pos++
                    break
                }
                if ((len and 0xC0) == 0xC0) {
                    pos += 2
                    break
                }
                pos += 1 + len
            }
            // Skip QTYPE (2B) + QCLASS (2B)
            pos += 4
            if (pos > limit) return limit
        }
        return pos.coerceAtMost(limit)
    }

    internal fun computeIpv4Checksum(header: ByteArray, headerLength: Int): Int {
        var sum = 0
        var i = 0
        while (i < headerLength) {
            val word = ((header[i].toInt() and 0xFF) shl 8) or (header[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }

    private fun readUInt16(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
    }

    private fun writeUInt16(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 1] = (value and 0xFF).toByte()
    }
}
