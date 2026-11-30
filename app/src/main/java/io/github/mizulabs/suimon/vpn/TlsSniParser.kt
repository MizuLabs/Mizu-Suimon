package io.github.mizulabs.suimon.vpn

/**
 * Pure Kotlin parser for extracting the Server Name Indication (SNI) hostname
 * from a TLS ClientHello handshake payload (RFC 5246 / RFC 8446 / RFC 6066).
 */
object TlsSniParser {

    private const val CONTENT_TYPE_HANDSHAKE = 0x16
    private const val HANDSHAKE_TYPE_CLIENT_HELLO = 0x01
    private const val EXTENSION_SERVER_NAME = 0x0000
    private const val NAME_TYPE_HOST_NAME = 0x00

    fun extractSniHostname(packet: ByteArray, payloadOffset: Int, payloadLength: Int): String? {
        if (payloadLength < 43) return null
        val end = minOf(packet.size, payloadOffset + payloadLength)
        if (payloadOffset < 0 || payloadOffset + 5 > end) return null

        // TLS Record Header: ContentType(1) + Version(2) + Length(2)
        val contentType = packet[payloadOffset].toInt() and 0xFF
        if (contentType != CONTENT_TYPE_HANDSHAKE) return null

        val majorVersion = packet[payloadOffset + 1].toInt() and 0xFF
        if (majorVersion != 0x03) return null

        val recordLength = readUInt16(packet, payloadOffset + 3)
        val recordEnd = minOf(end, payloadOffset + 5 + recordLength)

        var pos = payloadOffset + 5
        if (pos + 4 > recordEnd) return null

        // Handshake Header: MsgType(1) + Length(3)
        val handshakeType = packet[pos].toInt() and 0xFF
        if (handshakeType != HANDSHAKE_TYPE_CLIENT_HELLO) return null

        val handshakeLen = readUInt24(packet, pos + 1)
        pos += 4
        val helloEnd = minOf(recordEnd, pos + handshakeLen)

        // ClientHello: ClientVersion(2) + Random(32)
        pos += 34
        if (pos + 1 > helloEnd) return null

        // Session ID: Length(1) + Data
        val sessionIdLen = packet[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen
        if (pos + 2 > helloEnd) return null

        // Cipher Suites: Length(2) + Data
        val cipherSuitesLen = readUInt16(packet, pos)
        pos += 2 + cipherSuitesLen
        if (pos + 1 > helloEnd) return null

        // Compression Methods: Length(1) + Data
        val compressionMethodsLen = packet[pos].toInt() and 0xFF
        pos += 1 + compressionMethodsLen
        if (pos + 2 > helloEnd) return null

        // Extensions: TotalLength(2) + Extension entries
        val extensionsTotalLen = readUInt16(packet, pos)
        pos += 2
        val extensionsEnd = minOf(helloEnd, pos + extensionsTotalLen)

        while (pos + 4 <= extensionsEnd) {
            val extType = readUInt16(packet, pos)
            val extLen = readUInt16(packet, pos + 2)
            pos += 4
            if (pos + extLen > extensionsEnd) return null

            if (extType == EXTENSION_SERVER_NAME) {
                return parseServerNameExtension(packet, pos, pos + extLen)
            }
            pos += extLen
        }
        return null
    }

    private fun parseServerNameExtension(buf: ByteArray, start: Int, end: Int): String? {
        if (start + 2 > end) return null
        val listLen = readUInt16(buf, start)
        var pos = start + 2
        val listEnd = minOf(end, pos + listLen)

        while (pos + 3 <= listEnd) {
            val nameType = buf[pos].toInt() and 0xFF
            val nameLen = readUInt16(buf, pos + 1)
            pos += 3
            if (pos + nameLen > listEnd) return null
            if (nameType == NAME_TYPE_HOST_NAME && nameLen > 0) {
                return String(buf, pos, nameLen, Charsets.US_ASCII).lowercase()
            }
            pos += nameLen
        }
        return null
    }

    private fun readUInt16(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
    }

    private fun readUInt24(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 16) or
            ((buf[offset + 1].toInt() and 0xFF) shl 8) or
            (buf[offset + 2].toInt() and 0xFF)
    }
}
