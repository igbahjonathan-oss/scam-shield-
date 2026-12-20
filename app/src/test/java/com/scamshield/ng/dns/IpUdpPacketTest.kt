package com.scamshield.ng.dns

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class IpUdpPacketTest {
    @Test
    fun parsesAndRepliesToIpv4UdpPacket() {
        val input = ipv4Request()
        val parsed = IpUdpPacket.parse(input)
        val reply = IpUdpPacket.parse(parsed.reply(byteArrayOf(4, 5, 6)))

        assertEquals(53000, parsed.sourcePort)
        assertEquals(53, parsed.destinationPort)
        assertEquals(53, reply.sourcePort)
        assertEquals(53000, reply.destinationPort)
        assertArrayEquals(parsed.destinationAddress, reply.sourceAddress)
        assertArrayEquals(parsed.sourceAddress, reply.destinationAddress)
        assertArrayEquals(byteArrayOf(4, 5, 6), reply.payload)
        assertTrue(validIpv4HeaderChecksum(parsed.reply(byteArrayOf(4, 5, 6))))
    }

    @Test
    fun parsesAndRepliesToIpv6UdpPacket() {
        val input = ipv6Request()
        val parsed = IpUdpPacket.parse(input)
        val replyPacket = parsed.reply(byteArrayOf(8, 9))
        val reply = IpUdpPacket.parse(replyPacket)

        assertEquals(53001, parsed.sourcePort)
        assertEquals(53, parsed.destinationPort)
        assertEquals(53, reply.sourcePort)
        assertEquals(53001, reply.destinationPort)
        assertArrayEquals(parsed.destinationAddress, reply.sourceAddress)
        assertArrayEquals(byteArrayOf(8, 9), reply.payload)
        assertTrue(validUdpChecksum(replyPacket, ipv6 = true))
    }

    @Test
    fun rejectsMalformedAndFragmentedPackets() {
        assertInvalid(byteArrayOf(0x45))
        assertInvalid(ipv4Request().copyOf(10))
        assertInvalid(ipv4Request().also { it[6] = 0x20 })
        assertInvalid(ipv6Request().also { it[6] = 6 })
        assertInvalid(ipv4Request().also { it[26] = (it[26].toInt() xor 1).toByte() })
    }

    private fun assertInvalid(packet: ByteArray) {
        try {
            IpUdpPacket.parse(packet)
            throw AssertionError("Expected malformed IP packet to be rejected")
        } catch (_: IpPacketFormatException) {
            // Expected.
        }
    }

    private fun ipv4Request(): ByteArray {
        val source = byteArrayOf(10, 0, 0, 2)
        val destination = byteArrayOf(10, 0, 0, 1)
        return IpUdpPacket(
            sourceAddress = destination,
            destinationAddress = source,
            sourcePort = 53,
            destinationPort = 53000,
            payload = byteArrayOf(1, 2),
            hopLimit = 64
        ).reply(byteArrayOf(3, 4))
    }

    private fun ipv6Request(): ByteArray {
        val source = ByteArray(16).also { it[15] = 2 }
        val destination = ByteArray(16).also { it[15] = 1 }
        return IpUdpPacket(
            sourceAddress = destination,
            destinationAddress = source,
            sourcePort = 53,
            destinationPort = 53001,
            payload = byteArrayOf(1, 2),
            hopLimit = 64
        ).reply(byteArrayOf(3, 4))
    }

    private fun validIpv4HeaderChecksum(packet: ByteArray): Boolean {
        var sum = 0
        for (i in 0 until 20 step 2) {
            sum += ((packet[i].toInt() and 0xff) shl 8) or (packet[i + 1].toInt() and 0xff)
        }
        while (sum ushr 16 != 0) sum = (sum and 0xffff) + (sum ushr 16)
        return sum == 0xffff
    }

    private fun validUdpChecksum(packet: ByteArray, ipv6: Boolean): Boolean {
        val udpOffset = if (ipv6) 40 else 20
        val udpLength = ((packet[udpOffset + 4].toInt() and 0xff) shl 8) or
            (packet[udpOffset + 5].toInt() and 0xff)
        val pseudoHeader = if (ipv6) {
            ByteArray(40).also {
                packet.copyOfRange(8, 24).copyInto(it)
                packet.copyOfRange(24, 40).copyInto(it, 16)
                it[34] = (udpLength ushr 8).toByte()
                it[35] = udpLength.toByte()
                it[39] = 17
            }
        } else {
            ByteArray(12).also {
                packet.copyOfRange(12, 16).copyInto(it)
                packet.copyOfRange(16, 20).copyInto(it, 4)
                it[9] = 17
                it[10] = (udpLength ushr 8).toByte()
                it[11] = udpLength.toByte()
            }
        }
        var sum = checksumSum(pseudoHeader) + checksumSum(packet, udpOffset, udpLength)
        while (sum ushr 16 != 0) sum = (sum and 0xffff) + (sum ushr 16)
        return sum == 0xffff
    }

    private fun checksumSum(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size): Int {
        var sum = 0
        var index = offset
        while (index + 1 < offset + length) {
            sum += ((bytes[index].toInt() and 0xff) shl 8) or (bytes[index + 1].toInt() and 0xff)
            index += 2
        }
        if (index < offset + length) sum += (bytes[index].toInt() and 0xff) shl 8
        return sum
    }
}
