package io.github.mizulabs.suimon.vpn

import java.net.InetAddress

/**
 * Inspects IPv4 and IPv6 packets read from the local TUN interface to enforce anti-bypass rules:
 * - Drops QUIC (UDP port 443) so Chrome/Chromium falls back from HTTP/3 to standard TCP HTTPS.
 * - Drops ALL port 853 traffic (DNS-over-TLS / DNS-over-QUIC).
 * - Drops/resets connections to popular public DoH resolvers (IPv4, IPv6, and DoH hostnames)
 *   so browsers cannot bypass Suimon's DNS filter via custom Secure DNS settings.
 * - Identifies standard UDP/TCP port 53 DNS traffic.
 * - Extracts TLS ClientHello SNI hostnames on TCP port 443 and flags blocked domains or DoH hosts.
 */
object PacketInspector {

    const val PROTOCOL_TCP = 6
    const val PROTOCOL_UDP = 17
    private const val PORT_DNS = 53
    private const val PORT_HTTPS_QUIC_DOH = 443
    private const val PORT_DOT = 853

    val BLOCKED_DOH_IPV4_LIST: List<String> = listOf(
        // Google Public DNS
        "8.8.8.8",
        "8.8.4.4",
        // Cloudflare DNS & DoH endpoints
        "1.1.1.1",
        "1.0.0.1",
        "1.1.1.2",
        "1.0.0.2",
        "1.1.1.3",
        "1.0.0.3",
        "104.16.248.249",
        "104.16.249.249",
        // Quad9
        "9.9.9.9",
        "149.112.112.112",
        // AdGuard
        "94.140.14.14",
        "94.140.15.15",
        "94.140.14.15",
        "94.140.15.16",
        "94.140.14.140",
        "94.140.14.141",
        // OpenDNS / Cisco Umbrella
        "146.112.41.2",
        "208.67.222.222",
        "208.67.220.220",
        // CleanBrowsing
        "185.228.168.10",
        "185.228.168.168",
        "185.228.169.168",
        // NextDNS
        "45.90.28.0",
        "45.90.30.0",
        // ControlD
        "76.76.2.0",
        "76.76.10.0",
    )

    val BLOCKED_DOH_IPV6_LIST: List<String> = listOf(
        "2001:4860:4860::8888",
        "2001:4860:4860::8844",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
        "2620:fe::fe",
        "2620:fe::9",
        "2a10:50c0::ad1:ff",
        "2a10:50c0::ad2:ff",
        "2a10:50c0::bad1:ff",
        "2a10:50c0::bad2:ff",
    )

    /**
     * Known DoH provider hostnames & browser DoH canary domains.
     * Blocking these in BOTH DNS (NXDOMAIN) and TLS SNI (TCP RST) prevents Chrome/Firefox
     * from bypassing Suimon via custom Secure DNS URLs (e.g., cloudflare-dns.com, dns.google,
     * dns.nextdns.io, doh.opendns.com) even when the provider uses CDN/anycast IPs.
     */
    val BLOCKED_DOH_HOSTNAMES: Set<String> = setOf(
        "use-application-dns.net",
        "mask.icloud.com",
        "mask-h2.icloud.com",
        "dns.google",
        "dns.google.com",
        "dns64.dns.google",
        "cloudflare-dns.com",
        "one.one.one.one",
        "chrome.cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "security.cloudflare-dns.com",
        "family.cloudflare-dns.com",
        "dns.quad9.net",
        "dns9.quad9.net",
        "dns11.quad9.net",
        "doh.opendns.com",
        "doh.familyshield.opendns.com",
        "dns.adguard.com",
        "dns.adguard-dns.com",
        "family.adguard-dns.com",
        "unfiltered.adguard-dns.com",
        "dns.nextdns.io",
        "doh.cleanbrowsing.org",
        "doh.dns.sb",
        "dns.mullvad.net",
        "freedns.controld.com",
        "dns.controld.com",
    )

    private class IpKey(val bytes: ByteArray) {
        override fun equals(other: Any?): Boolean {
            return other is IpKey && bytes.contentEquals(other.bytes)
        }

        override fun hashCode(): Int = bytes.contentHashCode()
    }

    private val blockedDohIpv4Ints: IntArray by lazy {
        BLOCKED_DOH_IPV4_LIST.mapNotNull { ip ->
            runCatching {
                val b = InetAddress.getByName(ip).address
                if (b.size == 4) readInt32(b, 0) else null
            }.getOrNull()
        }.toIntArray()
    }

    private val blockedDohIpv6Keys: Set<IpKey> by lazy {
        BLOCKED_DOH_IPV6_LIST
            .mapNotNull { ip -> runCatching { IpKey(InetAddress.getByName(ip).address) }.getOrNull() }
            .toSet()
    }

    sealed interface Verdict {
        data object DropQuic : Verdict
        data class BlockDohOrDot(val isTcp: Boolean) : Verdict
        data object DnsUdpQuery : Verdict
        data object BlockDnsTcp : Verdict
        data class BlockTlsSni(val hostname: String) : Verdict
        data object DropOther : Verdict
    }

    fun inspect(
        packet: ByteArray,
        length: Int,
        blockedDomains: Set<String>,
        blockAllSni: Boolean = false,
    ): Verdict {
        if (length < 20) return Verdict.DropOther

        val version = (packet[0].toInt() ushr 4) and 0x0F
        val ipHeaderLen: Int
        val protocol: Int

        when (version) {
            4 -> {
                ipHeaderLen = (packet[0].toInt() and 0x0F) * 4
                if (ipHeaderLen < 20 || length < ipHeaderLen + 8) return Verdict.DropOther
                protocol = packet[9].toInt() and 0xFF
            }

            6 -> {
                ipHeaderLen = 40
                if (length < ipHeaderLen + 8) return Verdict.DropOther
                protocol = packet[6].toInt() and 0xFF
            }

            else -> return Verdict.DropOther
        }

        if (protocol != PROTOCOL_UDP && protocol != PROTOCOL_TCP) {
            return Verdict.DropOther
        }

        val dstPort = readUInt16(packet, ipHeaderLen + 2)

        // 1. Block QUIC (UDP port 443) to defeat Chrome/Chromium HTTP/3 bypass
        if (protocol == PROTOCOL_UDP && dstPort == PORT_HTTPS_QUIC_DOH) {
            return Verdict.DropQuic
        }

        // 2. Block ALL port 853 traffic (DNS-over-TLS / DNS-over-QUIC) universally
        if (dstPort == PORT_DOT) {
            return Verdict.BlockDohOrDot(isTcp = protocol == PROTOCOL_TCP)
        }

        // 3. Block known public DoH resolver IPs on port 443 (zero-allocation for IPv4!)
        if (dstPort == PORT_HTTPS_QUIC_DOH) {
            val isDohIp = if (version == 4) {
                isKnownDohIpv4Int(readInt32(packet, 16))
            } else {
                isKnownDohResolverIp(packet.copyOfRange(24, 40))
            }
            if (isDohIp) {
                return Verdict.BlockDohOrDot(isTcp = protocol == PROTOCOL_TCP)
            }
        }

        // 4. Standard DNS (UDP / TCP port 53)
        if (dstPort == PORT_DNS) {
            return if (protocol == PROTOCOL_UDP) Verdict.DnsUdpQuery else Verdict.BlockDnsTcp
        }

        // 5. Single-packet TLS ClientHello SNI filtering on TCP port 443
        //    (Multi-segment ClientHello SNI is also handled inside LocalTcpForwarder!)
        if (protocol == PROTOCOL_TCP && dstPort == PORT_HTTPS_QUIC_DOH) {
            if (length >= ipHeaderLen + 20) {
                val tcpHeaderLen = ((packet[ipHeaderLen + 12].toInt() ushr 4) and 0x0F) * 4
                val payloadOffset = ipHeaderLen + tcpHeaderLen
                val payloadLength = length - payloadOffset
                if (tcpHeaderLen >= 20 && payloadLength > 0) {
                    val sni = TlsSniParser.extractSniHostname(packet, payloadOffset, payloadLength)
                    if (sni != null) {
                        if (isDohProviderHostname(sni)) {
                            return Verdict.BlockDohOrDot(isTcp = true)
                        }
                        if (blockAllSni || DnsPacketCodec.isDomainBlocked(sni, blockedDomains)) {
                            return Verdict.BlockTlsSni(sni)
                        }
                    }
                }
            }
        }

        return Verdict.DropOther
    }

    fun isDohProviderHostname(hostname: String?): Boolean {
        return DnsPacketCodec.isDomainBlocked(hostname, BLOCKED_DOH_HOSTNAMES)
    }

    internal fun isKnownDohResolverIp(ipBytes: ByteArray): Boolean {
        if (ipBytes.size == 4) {
            return isKnownDohIpv4Int(readInt32(ipBytes, 0))
        }
        return IpKey(ipBytes) in blockedDohIpv6Keys
    }

    private fun isKnownDohIpv4Int(ipInt: Int): Boolean {
        val list = blockedDohIpv4Ints
        for (i in list.indices) {
            if (list[i] == ipInt) return true
        }
        return false
    }

    private fun readInt32(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 24) or
            ((buf[offset + 1].toInt() and 0xFF) shl 16) or
            ((buf[offset + 2].toInt() and 0xFF) shl 8) or
            (buf[offset + 3].toInt() and 0xFF)
    }

    private fun readUInt16(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
    }
}
