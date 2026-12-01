package io.github.mizulabs.suimon

import io.github.mizulabs.suimon.data.AppLanguage
import io.github.mizulabs.suimon.data.DnsPreset
import io.github.mizulabs.suimon.data.SuimonPreferences
import io.github.mizulabs.suimon.schedule.FocusSchedulePolicy
import io.github.mizulabs.suimon.vpn.DnsPacketCodec
import io.github.mizulabs.suimon.vpn.LocalDnsForwarder
import io.github.mizulabs.suimon.vpn.LocalDnsSinkhole
import io.github.mizulabs.suimon.vpn.PacketInspector
import io.github.mizulabs.suimon.vpn.TcpResetBuilder
import io.github.mizulabs.suimon.vpn.TcpRstRateLimiter
import io.github.mizulabs.suimon.vpn.TlsSniParser
import io.github.mizulabs.suimon.vpn.forwarder.Ipv4PacketUtils
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.util.Calendar
import java.util.TimeZone

class SuimonCoreUnitTest {

    private val utc = TimeZone.getTimeZone("UTC")

    private fun epochAt(year: Int, month: Int, day: Int, hour: Int, minute: Int): Long {
        return Calendar.getInstance(utc).apply {
            set(Calendar.YEAR, year)
            set(Calendar.MONTH, month)
            set(Calendar.DAY_OF_MONTH, day)
            set(Calendar.HOUR_OF_DAY, hour)
            set(Calendar.MINUTE, minute)
            set(Calendar.SECOND, 0)
            set(Calendar.MILLISECOND, 0)
        }.timeInMillis
    }

    @Test
    fun overnightFocusWindow_19to06_evaluatesBoundariesCorrectly() {
        val prefs = SuimonPreferences(scheduleEnabled = true)

        assertFalse(FocusSchedulePolicy.isWithinFocusWindow(epochAt(2026, Calendar.NOVEMBER, 30, 18, 59), prefs, utc))
        assertTrue(FocusSchedulePolicy.isWithinFocusWindow(epochAt(2026, Calendar.NOVEMBER, 30, 19, 0), prefs, utc))
        assertTrue(FocusSchedulePolicy.isWithinFocusWindow(epochAt(2026, Calendar.NOVEMBER, 30, 23, 45), prefs, utc))
        assertTrue(FocusSchedulePolicy.isWithinFocusWindow(epochAt(2026, Calendar.DECEMBER, 1, 0, 0), prefs, utc))
        assertTrue(FocusSchedulePolicy.isWithinFocusWindow(epochAt(2026, Calendar.DECEMBER, 1, 5, 59), prefs, utc))
        assertFalse(FocusSchedulePolicy.isWithinFocusWindow(epochAt(2026, Calendar.DECEMBER, 1, 6, 0), prefs, utc))
    }

    @Test
    fun shouldVpnBeActive_respectsAuthorizedOverrideUntilWindowEnd() {
        val now2200 = epochAt(2026, Calendar.NOVEMBER, 30, 22, 0)
        val end0600 = FocusSchedulePolicy.currentWindowEndMillis(now2200, SuimonPreferences(), utc)

        val expectedEnd = epochAt(2026, Calendar.DECEMBER, 1, 6, 0)
        assertEquals(expectedEnd, end0600)

        val activePrefs = SuimonPreferences(scheduleEnabled = true)
        assertTrue(FocusSchedulePolicy.shouldVpnBeActive(activePrefs, now2200, utc))

        val bypassedPrefs = activePrefs.copy(overrideBypassUntilEpochMillis = end0600)
        assertFalse(FocusSchedulePolicy.shouldVpnBeActive(bypassedPrefs, now2200, utc))

        val nextEvening1900 = epochAt(2026, Calendar.DECEMBER, 1, 19, 0)
        assertTrue(FocusSchedulePolicy.shouldVpnBeActive(bypassedPrefs, nextEvening1900, utc))
    }

    @Test
    fun localDnsSinkhole_returnsValidNxdomainForUdp53Query() {
        val query = buildSampleIpv4UdpDnsQuery("www.tiktok.com")
        val reply = LocalDnsSinkhole.buildNxdomainResponse(query, query.size)
        assertNotNull(reply)
        reply!!

        assertEquals(2, reply[15].toInt() and 0xFF)
        assertEquals(1, reply[19].toInt() and 0xFF)
        assertEquals(53, ((reply[20].toInt() and 0xFF) shl 8) or (reply[21].toInt() and 0xFF))
        assertEquals(0xD431, ((reply[22].toInt() and 0xFF) shl 8) or (reply[23].toInt() and 0xFF))
        assertEquals(0x81, reply[30].toInt() and 0xFF)
        assertEquals(0x83, reply[31].toInt() and 0xFF)
        assertEquals(0, LocalDnsSinkhole.computeIpv4Checksum(reply, 20))

        val tcpPacket = query.copyOf().apply { this[9] = 6 }
        assertNull(LocalDnsSinkhole.buildNxdomainResponse(tcpPacket, tcpPacket.size))

        // Verify EDNS0 OPT additional record (11 trailing bytes, ARCOUNT=1) is stripped cleanly
        val edns0Opt = byteArrayOf(0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
        val queryWithEdns0 = ByteArray(query.size + edns0Opt.size)
        System.arraycopy(query, 0, queryWithEdns0, 0, query.size)
        System.arraycopy(edns0Opt, 0, queryWithEdns0, query.size, edns0Opt.size)
        // Update IPv4 totalLength, UDP length, and ARCOUNT=1
        queryWithEdns0[2] = ((queryWithEdns0.size ushr 8) and 0xFF).toByte()
        queryWithEdns0[3] = (queryWithEdns0.size and 0xFF).toByte()
        val udpLenEdns = queryWithEdns0.size - 20
        queryWithEdns0[24] = ((udpLenEdns ushr 8) and 0xFF).toByte()
        queryWithEdns0[25] = (udpLenEdns and 0xFF).toByte()
        queryWithEdns0[39] = 1 // ARCOUNT = 1

        val cleanReply = LocalDnsSinkhole.buildNxdomainResponse(queryWithEdns0, queryWithEdns0.size)
        assertNotNull(cleanReply)
        cleanReply!!
        assertEquals(query.size, cleanReply.size) // 11-byte OPT stripped cleanly!
        assertEquals(0, cleanReply[39].toInt() and 0xFF) // ARCOUNT = 0
        assertEquals(0, LocalDnsSinkhole.computeIpv4Checksum(cleanReply, 20))
    }

    @Test
    fun dnsPacketCodec_parsesQnameMatchesSubdomainsAndWrapsResponse() {
        val queryPacket = buildSampleIpv4UdpDnsQuery("www.tiktok.com")
        val parsed = DnsPacketCodec.parseIpv4UdpDnsQuery(queryPacket, queryPacket.size)
        assertNotNull(parsed)
        parsed!!

        assertEquals("www.tiktok.com", parsed.qname)
        assertEquals(0xD431, parsed.srcPort)
        assertEquals(53, parsed.dstPort)

        val blocklist = setOf("tiktok.com", "instagram.com")
        assertTrue(DnsPacketCodec.isDomainBlocked("tiktok.com", blocklist))
        assertTrue(DnsPacketCodec.isDomainBlocked("www.tiktok.com", blocklist))
        assertTrue(DnsPacketCodec.isDomainBlocked("api.m.tiktok.com", blocklist))
        assertFalse(DnsPacketCodec.isDomainBlocked("nottiktok.com", blocklist))
        assertFalse(DnsPacketCodec.isDomainBlocked("google.com", blocklist))

        val fakeUpstreamReply = parsed.dnsPayload.copyOf().apply {
            this[2] = 0x81.toByte()
            this[3] = 0x80.toByte()
        }
        val wrapped = DnsPacketCodec.buildIpv4UdpResponsePacket(parsed, fakeUpstreamReply)
        assertEquals(20 + 8 + fakeUpstreamReply.size, wrapped.size)
        assertEquals(0, LocalDnsSinkhole.computeIpv4Checksum(wrapped, 20))
        assertEquals(53, ((wrapped[20].toInt() and 0xFF) shl 8) or (wrapped[21].toInt() and 0xFF))
        assertEquals(0xD431, ((wrapped[22].toInt() and 0xFF) shl 8) or (wrapped[23].toInt() and 0xFF))
    }

    @Test
    fun packetInspector_dropsQuicAndBlocksIpv4AndIpv6DohResolvers() {
        // IPv4 UDP port 443 (QUIC)
        val quicV4 = buildIpv4TransportPacket("10.215.173.1", "142.250.190.46", PacketInspector.PROTOCOL_UDP, 55000, 443, ByteArray(16))
        assertEquals(PacketInspector.Verdict.DropQuic, PacketInspector.inspect(quicV4, quicV4.size, emptySet()))

        // IPv6 UDP port 443 (QUIC)
        val quicV6 = buildIpv6TransportPacket("fd00:215:173::1", "2606:4700:4700::1111", PacketInspector.PROTOCOL_UDP, 55000, 443, ByteArray(16))
        assertEquals(PacketInspector.Verdict.DropQuic, PacketInspector.inspect(quicV6, quicV6.size, emptySet()))

        // IPv4 TCP port 443 to Google DoH 8.8.8.8
        val dohGoogle = buildIpv4TransportPacket("10.215.173.1", "8.8.8.8", PacketInspector.PROTOCOL_TCP, 55001, 443, ByteArray(0))
        assertEquals(
            PacketInspector.Verdict.BlockDohOrDot(isTcp = true),
            PacketInspector.inspect(dohGoogle, dohGoogle.size, emptySet()),
        )

        // IPv4 TCP port 853 to Cloudflare DoT 1.1.1.1
        val dotCloudflare = buildIpv4TransportPacket("10.215.173.1", "1.1.1.1", PacketInspector.PROTOCOL_TCP, 55002, 853, ByteArray(0))
        assertEquals(
            PacketInspector.Verdict.BlockDohOrDot(isTcp = true),
            PacketInspector.inspect(dotCloudflare, dotCloudflare.size, emptySet()),
        )

        // IPv6 TCP port 443 to Google IPv6 DoH 2001:4860:4860::8888
        val dohV6 = buildIpv6TransportPacket("fd00:215:173::1", "2001:4860:4860::8888", PacketInspector.PROTOCOL_TCP, 55003, 443, ByteArray(0))
        assertEquals(
            PacketInspector.Verdict.BlockDohOrDot(isTcp = true),
            PacketInspector.inspect(dohV6, dohV6.size, emptySet()),
        )

        // TCP DNS port 53
        val tcpDns = buildIpv4TransportPacket("10.215.173.1", "10.215.173.2", PacketInspector.PROTOCOL_TCP, 55004, 53, ByteArray(0))
        assertEquals(PacketInspector.Verdict.BlockDnsTcp, PacketInspector.inspect(tcpDns, tcpDns.size, emptySet()))

        // Universal port 853 DoT blocking (even for arbitrary IP)
        val arbitraryDot = buildIpv4TransportPacket("10.215.173.1", "203.0.113.55", PacketInspector.PROTOCOL_TCP, 55005, 853, ByteArray(0))
        assertEquals(
            PacketInspector.Verdict.BlockDohOrDot(isTcp = true),
            PacketInspector.inspect(arbitraryDot, arbitraryDot.size, emptySet()),
        )

        // Chrome custom DoH hostname blocking (Cloudflare CDN IP + SNI)
        assertTrue(PacketInspector.isDohProviderHostname("chrome.cloudflare-dns.com"))
        assertTrue(PacketInspector.isDohProviderHostname("dns.google"))
        assertTrue(PacketInspector.isDohProviderHostname("abc123.dns.nextdns.io"))
        assertTrue(PacketInspector.isDohProviderHostname("use-application-dns.net"))
        assertFalse(PacketInspector.isDohProviderHostname("www.google.com"))

        val dohSniHello = buildTlsClientHello("chrome.cloudflare-dns.com")
        val dohSniPkt = buildIpv4TransportPacket("10.215.173.1", "203.0.113.77", PacketInspector.PROTOCOL_TCP, 55006, 443, dohSniHello)
        assertEquals(
            PacketInspector.Verdict.BlockDohOrDot(isTcp = true),
            PacketInspector.inspect(dohSniPkt, dohSniPkt.size, emptySet()),
        )
    }

    @Test
    fun tlsSniParserAndTcpResetBuilder_filterBlockedHttpsAndCraftValidRst() {
        val tlsPayload = buildTlsClientHello("www.tiktok.com")
        assertEquals("www.tiktok.com", TlsSniParser.extractSniHostname(tlsPayload, 0, tlsPayload.size))

        val tcpHttpsV4 = buildIpv4TransportPacket(
            srcIp = "10.215.173.1",
            dstIp = "203.0.113.10",
            protocol = PacketInspector.PROTOCOL_TCP,
            srcPort = 51234,
            dstPort = 443,
            payload = tlsPayload,
        )
        val verdict = PacketInspector.inspect(tcpHttpsV4, tcpHttpsV4.size, setOf("tiktok.com"))
        assertEquals(PacketInspector.Verdict.BlockTlsSni("www.tiktok.com"), verdict)

        // Non-blocked domain should not trigger BlockTlsSni
        val allowedVerdict = PacketInspector.inspect(tcpHttpsV4, tcpHttpsV4.size, setOf("instagram.com"))
        assertEquals(PacketInspector.Verdict.DropOther, allowedVerdict)

        // Verify IPv4 TCP RST packet checksum & flags
        val rstV4 = TcpResetBuilder.buildTcpReset(tcpHttpsV4, tcpHttpsV4.size)
        assertNotNull(rstV4)
        rstV4!!
        assertEquals(40, rstV4.size)
        assertEquals(0, LocalDnsSinkhole.computeIpv4Checksum(rstV4, 20))
        assertEquals(0, TcpResetBuilder.computeIpv4TcpChecksum(rstV4, 20, 20))
        assertEquals(0x14, rstV4[33].toInt() and 0xFF) // RST | ACK

        // Verify IPv6 TCP RST packet checksum & flags
        val tcpHttpsV6 = buildIpv6TransportPacket(
            srcIp = "fd00:215:173::1",
            dstIp = "2001:db8::10",
            protocol = PacketInspector.PROTOCOL_TCP,
            srcPort = 51234,
            dstPort = 443,
            payload = tlsPayload,
        )
        val rstV6 = TcpResetBuilder.buildTcpReset(tcpHttpsV6, tcpHttpsV6.size)
        assertNotNull(rstV6)
        rstV6!!
        assertEquals(60, rstV6.size)
        assertEquals(0, TcpResetBuilder.computeIpv6TcpChecksum(rstV6, 40, 20))
        assertEquals(0x14, rstV6[53].toInt() and 0xFF) // RST | ACK
    }

    @Test
    fun preferencesHelpers_validateIpv4AndNormalizeDomains() {
        assertTrue(SuimonPreferences.isValidIpv4("94.140.14.15"))
        assertTrue(SuimonPreferences.isValidIpv4("1.1.1.3"))
        assertFalse(SuimonPreferences.isValidIpv4("999.1.1.1"))
        assertFalse(SuimonPreferences.isValidIpv4("adguard.com"))

        assertEquals("tiktok.com", SuimonPreferences.normalizeDomain("https://TikTok.com/explore"))
        assertEquals("m.instagram.com", SuimonPreferences.normalizeDomain("  http://m.instagram.com:443/  "))

        // Only Family DNS presets + Custom exist (no non-family AdGuard Default)
        assertFalse(DnsPreset.entries.any { it.name == "ADGUARD_DEFAULT" })
        assertTrue(DnsPreset.entries.containsAll(listOf(DnsPreset.ADGUARD_FAMILY, DnsPreset.CLOUDFLARE_FAMILY, DnsPreset.CLEANBROWSING_FAMILY, DnsPreset.CUSTOM)))

        // Custom deactivation phrase minimum 50 chars enforcement
        val shortPhrasePrefs = SuimonPreferences(customDeactivationPhrase = "terlalu pendek", appLanguage = AppLanguage.ID)
        assertEquals(SuimonPreferences.DEFAULT_PHRASE_ID, shortPhrasePrefs.effectiveDeactivationPhrase())

        val validCustom = "Aku berjanji akan menyesal jika membuka hiburan malam ini dan mengorbankan tidur serta masa depanku"
        assertTrue(validCustom.length >= SuimonPreferences.MIN_CUSTOM_PHRASE_LENGTH)
        val customPrefs = SuimonPreferences(customDeactivationPhrase = validCustom, appLanguage = AppLanguage.EN)
        assertEquals(validCustom, customPrefs.effectiveDeactivationPhrase())

        // Custom daytime schedule 09:30 -> 17:15
        val dayPrefs = SuimonPreferences(startHour = 9, startMinute = 30, endHour = 17, endMinute = 15)
        assertFalse(FocusSchedulePolicy.isWithinFocusWindow(epochAt(2026, Calendar.NOVEMBER, 30, 9, 29), dayPrefs, utc))
        assertTrue(FocusSchedulePolicy.isWithinFocusWindow(epochAt(2026, Calendar.NOVEMBER, 30, 9, 30), dayPrefs, utc))
        assertTrue(FocusSchedulePolicy.isWithinFocusWindow(epochAt(2026, Calendar.NOVEMBER, 30, 17, 14), dayPrefs, utc))
        assertFalse(FocusSchedulePolicy.isWithinFocusWindow(epochAt(2026, Calendar.NOVEMBER, 30, 17, 15), dayPrefs, utc))
    }

    @Test
    fun ipv4PacketUtils_buildsValidSynAckMssAndOddPayloadTcpChecksums() {
        val srcIp = byteArrayOf(93.toByte(), 184.toByte(), 216.toByte(), 34)
        val dstIp = byteArrayOf(10, 215.toByte(), 173.toByte(), 1)

        // SYN+ACK with MSS=1360 option (24-byte TCP header)
        val synAck = Ipv4PacketUtils.buildIpv4TcpPacket(
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = 443,
            dstPort = 54321,
            seq = 1000L,
            ack = 2001L,
            flags = Ipv4PacketUtils.TCP_SYN or Ipv4PacketUtils.TCP_ACK,
            mssOption = 1360,
        )
        assertEquals(44, synAck.size)
        assertEquals(0, LocalDnsSinkhole.computeIpv4Checksum(synAck, 20))
        assertEquals(0, Ipv4PacketUtils.computeIpv4TcpChecksum(synAck, 20, 24))
        assertEquals(0x60, synAck[32].toInt() and 0xFF) // Data offset = 6 (24 bytes)

        // PSH+ACK with odd-length payload (11 bytes)
        val payload = "hello world".toByteArray(Charsets.US_ASCII)
        val dataPkt = Ipv4PacketUtils.buildIpv4TcpPacket(
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = 443,
            dstPort = 54321,
            seq = 1001L,
            ack = 2001L,
            flags = Ipv4PacketUtils.TCP_PSH or Ipv4PacketUtils.TCP_ACK,
            payload = payload,
        )
        assertEquals(20 + 20 + payload.size, dataPkt.size)
        assertEquals(0, LocalDnsSinkhole.computeIpv4Checksum(dataPkt, 20))
        assertEquals(0, Ipv4PacketUtils.computeIpv4TcpChecksum(dataPkt, 20, 20 + payload.size))

        // UDP reply packet
        val udpPkt = Ipv4PacketUtils.buildIpv4UdpPacket(srcIp, dstIp, 123, 55555, payload)
        assertEquals(20 + 8 + payload.size, udpPkt.size)
        assertEquals(0, LocalDnsSinkhole.computeIpv4Checksum(udpPkt, 20))
    }

    @Test
    fun tcpRstRateLimiter_throttlesSpamAndRefillsOverTime() {
        var fakeClockMs = 1_000L
        val limiter = TcpRstRateLimiter(
            maxBurst = 3.0,
            tokensPerSecond = 2.0,
            clockMs = { fakeClockMs },
        )
        val spamPkt = buildIpv4TransportPacket(
            srcIp = "10.215.173.1",
            dstIp = "203.0.113.99",
            protocol = PacketInspector.PROTOCOL_TCP,
            srcPort = 40001,
            dstPort = 443,
            payload = ByteArray(0),
        )

        // First 3 burst packets allowed immediately
        assertTrue(limiter.allowPacket(spamPkt, spamPkt.size))
        assertTrue(limiter.allowPacket(spamPkt, spamPkt.size))
        assertTrue(limiter.allowPacket(spamPkt, spamPkt.size))
        // 4th & 5th immediate retries are silently dropped
        assertFalse(limiter.allowPacket(spamPkt, spamPkt.size))
        assertFalse(limiter.allowPacket(spamPkt, spamPkt.size))

        // Different target IP/port has its own bucket
        val otherTarget = buildIpv4TransportPacket(
            srcIp = "10.215.173.1",
            dstIp = "198.51.100.5",
            protocol = PacketInspector.PROTOCOL_TCP,
            srcPort = 40002,
            dstPort = 443,
            payload = ByteArray(0),
        )
        assertTrue(limiter.allowPacket(otherTarget, otherTarget.size))

        // After 500ms at 2 tokens/sec -> 1 token refilled
        fakeClockMs += 500L
        assertTrue(limiter.allowPacket(spamPkt, spamPkt.size))
        assertFalse(limiter.allowPacket(spamPkt, spamPkt.size))

        // Zero-allocation buildTcpResetInto writes valid 40-byte IPv4 RST into scratch buffer
        val scratch = ByteArray(TcpResetBuilder.IPV6_RST_PACKET_LEN)
        val rstLen = TcpResetBuilder.buildTcpResetInto(spamPkt, spamPkt.size, scratch)
        assertEquals(TcpResetBuilder.IPV4_RST_PACKET_LEN, rstLen)
        assertEquals(0, LocalDnsSinkhole.computeIpv4Checksum(scratch, 20))
        assertEquals(0, TcpResetBuilder.computeIpv4TcpChecksum(scratch, 20, 20))
    }

    @Test
    fun localDnsForwarder_parseHttpBody_enforces64KbChunkAndBodyLimits() {
        // 1. Valid chunked HTTP 200 DoH response (16-byte DNS payload)
        val dnsPayload = ByteArray(16) { (it + 1).toByte() }
        val validChunked = ByteArrayOutputStream().apply {
            write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n".toByteArray(Charsets.US_ASCII))
            write(dnsPayload)
            write("\r\n0\r\n\r\n".toByteArray(Charsets.US_ASCII))
        }.toByteArray()
        val parsedValid = LocalDnsForwarder.parseHttpBody(BufferedInputStream(ByteArrayInputStream(validChunked)))
        assertNotNull(parsedValid)
        assertTrue(dnsPayload.contentEquals(parsedValid!!.first))
        assertFalse(parsedValid.second)

        // 2. Malicious huge single chunk size (0x100000 = 1 MB > 64 KB) rejected before allocation
        val hugeSingleChunk = (
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
                "100000\r\n"
            ).toByteArray(Charsets.US_ASCII)
        assertNull(LocalDnsForwarder.parseHttpBody(BufferedInputStream(ByteArrayInputStream(hugeSingleChunk))))

        // 3. Cumulative chunks exceeding MAX_HTTP_BODY_BYTES (40,000 + 40,000 > 65,536) rejected before 2nd alloc
        val chunk1 = ByteArray(40_000) { 0x41 }
        val cumulativeOverflow = ByteArrayOutputStream().apply {
            write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".toByteArray(Charsets.US_ASCII))
            write("${chunk1.size.toString(16)}\r\n".toByteArray(Charsets.US_ASCII))
            write(chunk1)
            write("\r\n${chunk1.size.toString(16)}\r\n".toByteArray(Charsets.US_ASCII))
        }.toByteArray()
        assertNull(LocalDnsForwarder.parseHttpBody(BufferedInputStream(ByteArrayInputStream(cumulativeOverflow))))

        // 4. Oversized Content-Length (> 65,536) rejected before allocation
        val hugeContentLength = (
            "HTTP/1.1 200 OK\r\nContent-Length: ${LocalDnsForwarder.MAX_HTTP_BODY_BYTES + 1}\r\n\r\n"
            ).toByteArray(Charsets.US_ASCII)
        assertNull(LocalDnsForwarder.parseHttpBody(BufferedInputStream(ByteArrayInputStream(hugeContentLength))))
    }

    private fun buildSampleIpv4UdpDnsQuery(domain: String): ByteArray {
        val qnameBytes = mutableListOf<Byte>()
        for (label in domain.split(".")) {
            qnameBytes.add(label.length.toByte())
            qnameBytes.addAll(label.toByteArray(Charsets.US_ASCII).toList())
        }
        qnameBytes.add(0)
        qnameBytes.addAll(listOf(0, 1, 0, 1))

        val dnsPayload = ByteArray(12 + qnameBytes.size).apply {
            this[0] = 0x12; this[1] = 0x34
            this[2] = 0x01; this[3] = 0x00
            this[4] = 0x00; this[5] = 0x01
            for (i in qnameBytes.indices) this[12 + i] = qnameBytes[i]
        }
        return buildIpv4TransportPacket(
            srcIp = "10.215.173.1",
            dstIp = "10.215.173.2",
            protocol = PacketInspector.PROTOCOL_UDP,
            srcPort = 0xD431,
            dstPort = 53,
            payload = dnsPayload,
        )
    }

    private fun buildIpv4TransportPacket(
        srcIp: String,
        dstIp: String,
        protocol: Int,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
    ): ByteArray {
        val transportHeaderLen = if (protocol == PacketInspector.PROTOCOL_TCP) 20 else 8
        val totalLen = 20 + transportHeaderLen + payload.size
        val packet = ByteArray(totalLen)
        packet[0] = 0x45
        packet[2] = ((totalLen ushr 8) and 0xFF).toByte()
        packet[3] = (totalLen and 0xFF).toByte()
        packet[8] = 64
        packet[9] = protocol.toByte()
        System.arraycopy(InetAddress.getByName(srcIp).address, 0, packet, 12, 4)
        System.arraycopy(InetAddress.getByName(dstIp).address, 0, packet, 16, 4)

        packet[20] = ((srcPort ushr 8) and 0xFF).toByte()
        packet[21] = (srcPort and 0xFF).toByte()
        packet[22] = ((dstPort ushr 8) and 0xFF).toByte()
        packet[23] = (dstPort and 0xFF).toByte()

        if (protocol == PacketInspector.PROTOCOL_UDP) {
            val udpLen = 8 + payload.size
            packet[24] = ((udpLen ushr 8) and 0xFF).toByte()
            packet[25] = (udpLen and 0xFF).toByte()
        } else {
            packet[32] = 0x50 // TCP data offset 5 (20 bytes)
            packet[33] = 0x18 // PSH | ACK
        }
        System.arraycopy(payload, 0, packet, 20 + transportHeaderLen, payload.size)
        return packet
    }

    private fun buildIpv6TransportPacket(
        srcIp: String,
        dstIp: String,
        protocol: Int,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
    ): ByteArray {
        val transportHeaderLen = if (protocol == PacketInspector.PROTOCOL_TCP) 20 else 8
        val payloadLen = transportHeaderLen + payload.size
        val packet = ByteArray(40 + payloadLen)
        packet[0] = 0x60
        packet[4] = ((payloadLen ushr 8) and 0xFF).toByte()
        packet[5] = (payloadLen and 0xFF).toByte()
        packet[6] = protocol.toByte()
        packet[7] = 64
        System.arraycopy(InetAddress.getByName(srcIp).address, 0, packet, 8, 16)
        System.arraycopy(InetAddress.getByName(dstIp).address, 0, packet, 24, 16)

        packet[40] = ((srcPort ushr 8) and 0xFF).toByte()
        packet[41] = (srcPort and 0xFF).toByte()
        packet[42] = ((dstPort ushr 8) and 0xFF).toByte()
        packet[43] = (dstPort and 0xFF).toByte()

        if (protocol == PacketInspector.PROTOCOL_UDP) {
            packet[44] = ((payloadLen ushr 8) and 0xFF).toByte()
            packet[45] = (payloadLen and 0xFF).toByte()
        } else {
            packet[52] = 0x50
            packet[53] = 0x18
        }
        System.arraycopy(payload, 0, packet, 40 + transportHeaderLen, payload.size)
        return packet
    }

    private fun buildTlsClientHello(hostname: String): ByteArray {
        val hostBytes = hostname.toByteArray(Charsets.US_ASCII)
        // ServerName extension payload: listLen(2) + type(1)=0 + nameLen(2) + hostBytes
        val sniListLen = 1 + 2 + hostBytes.size
        val sniExtLen = 2 + sniListLen
        val extensions = ByteArrayOutputStream().apply {
            // Extension type 0x0000 (SNI)
            write(0x00); write(0x00)
            write((sniExtLen ushr 8) and 0xFF); write(sniExtLen and 0xFF)
            write((sniListLen ushr 8) and 0xFF); write(sniListLen and 0xFF)
            write(0x00) // host_name
            write((hostBytes.size ushr 8) and 0xFF); write(hostBytes.size and 0xFF)
            write(hostBytes)
        }.toByteArray()

        val clientHelloBody = ByteArrayOutputStream().apply {
            write(0x03); write(0x03) // TLS 1.2
            write(ByteArray(32)) // Random
            write(0x00) // Session ID len = 0
            write(0x00); write(0x02); write(0x13); write(0x01) // 1 cipher suite
            write(0x01); write(0x00) // 1 compression method
            write((extensions.size ushr 8) and 0xFF); write(extensions.size and 0xFF)
            write(extensions)
        }.toByteArray()

        val handshake = ByteArrayOutputStream().apply {
            write(0x01) // ClientHello
            write((clientHelloBody.size ushr 16) and 0xFF)
            write((clientHelloBody.size ushr 8) and 0xFF)
            write(clientHelloBody.size and 0xFF)
            write(clientHelloBody)
        }.toByteArray()

        return ByteArrayOutputStream().apply {
            write(0x16) // Handshake record
            write(0x03); write(0x01) // Record TLS 1.0
            write((handshake.size ushr 8) and 0xFF); write(handshake.size and 0xFF)
            write(handshake)
        }.toByteArray()
    }
}
