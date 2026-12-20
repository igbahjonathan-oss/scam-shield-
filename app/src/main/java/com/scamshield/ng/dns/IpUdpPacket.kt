package com.scamshield.ng.dns

class IpPacketFormatException(message: String) : Exception(message)

data class IpUdpPacket(
    val sourceAddress: ByteArray,
    val destinationAddress: ByteArray,
    val sourcePort: Int,
    val destinationPort: Int,
    val payload: ByteArray,
    val hopLimit: Int
) {
    fun reply(payload: ByteArray): ByteArray {
        require(sourceAddress.size == destinationAddress.size)
        val udpLength = UDP_HEADER_SIZE + payload.size
        val udp = ByteArray(udpLength)
        putU16(udp, 0, destinationPort)
        putU16(udp, 2, sourcePort)
        putU16(udp, 4, udpLength)
        payload.copyInto(udp, UDP_HEADER_SIZE)
        putU16(udp, 6, transportChecksum(destinationAddress, sourceAddress, udp, isIpv6))
        return if (isIpv6) buildIpv6Reply(udp) else buildIpv4Reply(udp)
    }

    private val isIpv6: Boolean get() = sourceAddress.size == 16

    private fun buildIpv4Reply(udp: ByteArray): ByteArray {
        val packet = ByteArray(IPV4_HEADER_SIZE + udp.size)
        packet[0] = 0x45
        putU16(packet, 2, packet.size)
        packet[8] = hopLimit.coerceIn(1, 255).toByte()
        packet[9] = UDP_PROTOCOL.toByte()
        destinationAddress.copyInto(packet, 12)
        sourceAddress.copyInto(packet, 16)
        putU16(packet, 10, checksum(packet, 0, IPV4_HEADER_SIZE))
        udp.copyInto(packet, IPV4_HEADER_SIZE)
        return packet
    }

    private fun buildIpv6Reply(udp: ByteArray): ByteArray {
        val packet = ByteArray(IPV6_HEADER_SIZE + udp.size)
        packet[0] = 0x60
        putU16(packet, 4, udp.size)
        packet[6] = UDP_PROTOCOL.toByte()
        packet[7] = hopLimit.coerceIn(1, 255).toByte()
        destinationAddress.copyInto(packet, 8)
        sourceAddress.copyInto(packet, 24)
        udp.copyInto(packet, IPV6_HEADER_SIZE)
        return packet
    }

    companion object {
        private const val IPV4_HEADER_SIZE = 20
        private const val IPV6_HEADER_SIZE = 40
        private const val UDP_HEADER_SIZE = 8
        private const val UDP_PROTOCOL = 17

        fun parse(packet: ByteArray): IpUdpPacket {
            if (packet.isEmpty()) throw IpPacketFormatException("Empty IP packet")
            return when ((packet[0].toInt() ushr 4) and 0x0f) {
                4 -> parseIpv4(packet)
                6 -> parseIpv6(packet)
                else -> throw IpPacketFormatException("Unsupported IP version")
            }
        }

        private fun parseIpv4(packet: ByteArray): IpUdpPacket {
            if (packet.size < IPV4_HEADER_SIZE) throw IpPacketFormatException("Truncated IPv4 header")
            val headerSize = (packet[0].toInt() and 0x0f) * 4
            if (headerSize < IPV4_HEADER_SIZE || headerSize > packet.size) {
                throw IpPacketFormatException("Invalid IPv4 header length")
            }
            val totalLength = u16(packet, 2)
            if (totalLength < headerSize + UDP_HEADER_SIZE || totalLength > packet.size) {
                throw IpPacketFormatException("Invalid IPv4 packet length")
            }
            if (checksumFromSum(checksumSum(packet, 0, headerSize)) != 0) {
                throw IpPacketFormatException("Invalid IPv4 header checksum")
            }
            if (packet[9].toInt() and 0xff != UDP_PROTOCOL) {
                throw IpPacketFormatException("IPv4 packet is not UDP")
            }
            val fragment = u16(packet, 6)
            if (fragment and 0x3fff != 0) throw IpPacketFormatException("Fragmented IPv4 DNS is unsupported")
            return parseUdp(
                packet,
                headerSize,
                totalLength,
                packet.copyOfRange(12, 16),
                packet.copyOfRange(16, 20),
                packet[8].toInt() and 0xff
            )
        }

        private fun parseIpv6(packet: ByteArray): IpUdpPacket {
            if (packet.size < IPV6_HEADER_SIZE) throw IpPacketFormatException("Truncated IPv6 header")
            val payloadLength = u16(packet, 4)
            val totalLength = IPV6_HEADER_SIZE + payloadLength
            if (totalLength > packet.size || payloadLength < UDP_HEADER_SIZE) {
                throw IpPacketFormatException("Invalid IPv6 packet length")
            }
            var nextHeader = packet[6].toInt() and 0xff
            var cursor = IPV6_HEADER_SIZE
            var extensionCount = 0
            while (nextHeader in setOf(0, 43, 44, 51, 60)) {
                if (++extensionCount > 8 || cursor + 2 > totalLength) {
                    throw IpPacketFormatException("Invalid IPv6 extension chain")
                }
                val current = nextHeader
                nextHeader = packet[cursor].toInt() and 0xff
                val extensionSize = when (current) {
                    44 -> {
                        if (cursor + 8 > totalLength) throw IpPacketFormatException("Truncated IPv6 fragment")
                        val fragment = u16(packet, cursor + 2)
                        if (fragment and 0xfff9 != 0) {
                            throw IpPacketFormatException("Fragmented IPv6 DNS is unsupported")
                        }
                        8
                    }
                    51 -> ((packet[cursor + 1].toInt() and 0xff) + 2) * 4
                    else -> ((packet[cursor + 1].toInt() and 0xff) + 1) * 8
                }
                if (extensionSize < 8 || cursor + extensionSize > totalLength) {
                    throw IpPacketFormatException("Invalid IPv6 extension length")
                }
                cursor += extensionSize
            }
            if (nextHeader != UDP_PROTOCOL) throw IpPacketFormatException("IPv6 packet is not UDP")
            return parseUdp(
                packet,
                cursor,
                totalLength,
                packet.copyOfRange(8, 24),
                packet.copyOfRange(24, 40),
                packet[7].toInt() and 0xff
            )
        }

        private fun parseUdp(
            packet: ByteArray,
            offset: Int,
            packetEnd: Int,
            sourceAddress: ByteArray,
            destinationAddress: ByteArray,
            hopLimit: Int
        ): IpUdpPacket {
            if (offset + UDP_HEADER_SIZE > packetEnd) throw IpPacketFormatException("Truncated UDP header")
            val udpLength = u16(packet, offset + 4)
            if (udpLength < UDP_HEADER_SIZE || offset + udpLength != packetEnd) {
                throw IpPacketFormatException("Invalid UDP length")
            }
            val udpChecksum = u16(packet, offset + 6)
            val isIpv6 = sourceAddress.size == 16
            if (isIpv6 && udpChecksum == 0) {
                throw IpPacketFormatException("IPv6 UDP checksum is required")
            }
            if (udpChecksum != 0 &&
                checksumFromSum(
                    checksumSum(pseudoHeader(sourceAddress, destinationAddress, udpLength, isIpv6)) +
                        checksumSum(packet, offset, udpLength)
                ) != 0
            ) {
                throw IpPacketFormatException("Invalid UDP checksum")
            }
            return IpUdpPacket(
                sourceAddress,
                destinationAddress,
                u16(packet, offset),
                u16(packet, offset + 2),
                packet.copyOfRange(offset + UDP_HEADER_SIZE, packetEnd),
                hopLimit
            )
        }

        private fun transportChecksum(
            source: ByteArray,
            destination: ByteArray,
            udp: ByteArray,
            ipv6: Boolean
        ): Int {
            val sum = checksumSum(pseudoHeader(source, destination, udp.size, ipv6)) + checksumSum(udp)
            return checksumFromSum(sum).let { if (it == 0) 0xffff else it }
        }

        private fun pseudoHeader(
            source: ByteArray,
            destination: ByteArray,
            udpLength: Int,
            ipv6: Boolean
        ): ByteArray =
            if (ipv6) {
                ByteArray(40).also {
                    source.copyInto(it, 0)
                    destination.copyInto(it, 16)
                    it[34] = (udpLength ushr 8).toByte()
                    it[35] = udpLength.toByte()
                    it[39] = UDP_PROTOCOL.toByte()
                }
            } else {
                ByteArray(12).also {
                    source.copyInto(it, 0)
                    destination.copyInto(it, 4)
                    it[9] = UDP_PROTOCOL.toByte()
                    putU16(it, 10, udpLength)
                }
            }

        private fun checksum(bytes: ByteArray, offset: Int, length: Int): Int =
            checksumFromSum(checksumSum(bytes, offset, length))

        private fun checksumSum(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size): Long {
            var sum = 0L
            var index = offset
            while (index + 1 < offset + length) {
                sum += ((bytes[index].toInt() and 0xff) shl 8) or (bytes[index + 1].toInt() and 0xff)
                index += 2
            }
            if (index < offset + length) sum += (bytes[index].toInt() and 0xff) shl 8
            return sum
        }

        private fun checksumFromSum(initial: Long): Int {
            var sum = initial
            while (sum ushr 16 != 0L) sum = (sum and 0xffff) + (sum ushr 16)
            return sum.inv().toInt() and 0xffff
        }

        private fun u16(bytes: ByteArray, offset: Int): Int =
            ((bytes[offset].toInt() and 0xff) shl 8) or (bytes[offset + 1].toInt() and 0xff)

        private fun putU16(bytes: ByteArray, offset: Int, value: Int) {
            bytes[offset] = (value ushr 8).toByte()
            bytes[offset + 1] = value.toByte()
        }
    }
}
