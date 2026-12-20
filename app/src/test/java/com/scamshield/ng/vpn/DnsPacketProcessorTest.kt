package com.scamshield.ng.vpn

import com.scamshield.ng.dns.DnsMessage
import com.scamshield.ng.dns.DnsMessageTest
import com.scamshield.ng.dns.IpUdpPacket
import com.scamshield.ng.filtering.DomainFilter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsPacketProcessorTest {
    @Test
    fun blocksMatchingDomainWithoutCallingUpstream() {
        val processor = DnsPacketProcessor(
            filter = { DomainFilter.fromRules(listOf("ads.example.test"), emptyList()) },
            resolver = { _, _ -> throw AssertionError("Blocked query must not be forwarded") }
        )

        val result = processor.process(ipv4QueryPacket(query("img.ads.example.test")))
        val response = IpUdpPacket.parse(result.packet)
        val parsedQuery = DnsMessage.parseQuery(query("img.ads.example.test"))

        assertTrue(result.blocked)
        assertEquals("img.ads.example.test", result.domain)
        assertTrue(DnsMessage.validateResponse(response.payload, parsedQuery))
        assertEquals(3, response.payload[3].toInt() and 0x0f)
    }

    @Test
    fun forwardsPermittedQueryAndValidatesUpstreamResponse() {
        var called = false
        val processor = DnsPacketProcessor(
            filter = { DomainFilter.fromRules(emptyList(), emptyList()) },
            resolver = { request, _ ->
                called = true
                request.copyOf().also {
                    it[2] = 0x81.toByte()
                    it[3] = 0x80.toByte()
                }
            }
        )

        val result = processor.process(ipv4QueryPacket(query("allowed.example.test")))
        val response = IpUdpPacket.parse(result.packet)

        assertTrue(called)
        assertFalse(result.blocked)
        assertTrue(DnsMessage.validateResponse(response.payload, DnsMessage.parseQuery(query("allowed.example.test"))))
    }

    @Test
    fun returnsServFailWhenResolverResponseIsInvalid() {
        val processor = DnsPacketProcessor(
            filter = { DomainFilter.fromRules(emptyList(), emptyList()) },
            resolver = { _, _ -> byteArrayOf() }
        )

        val result = processor.process(ipv4QueryPacket(query("allowed.example.test")))
        val response = IpUdpPacket.parse(result.packet)

        assertEquals(2, response.payload[3].toInt() and 0x0f)
    }

    @Test
    fun returnsFormatErrorForMalformedDnsPayload() {
        val processor = DnsPacketProcessor(
            filter = { DomainFilter.fromRules(emptyList(), emptyList()) },
            resolver = { _, _ -> throw AssertionError("Malformed query must not be forwarded") }
        )

        val result = processor.process(ipv4QueryPacket(byteArrayOf(0x12, 0x34)))
        val response = IpUdpPacket.parse(result.packet)

        assertFalse(result.validQuery)
        assertEquals(1, response.payload[3].toInt() and 0x0f)
    }

    private fun ipv4QueryPacket(payload: ByteArray): ByteArray {
        val client = byteArrayOf(10, 77, 0, 2)
        val dns = byteArrayOf(10, 77, 0, 1)
        return IpUdpPacket(
            sourceAddress = dns,
            destinationAddress = client,
            sourcePort = 53,
            destinationPort = 53000,
            payload = byteArrayOf(0),
            hopLimit = 64
        ).reply(payload)
    }

    private fun query(domain: String): ByteArray =
        DnsMessageTest.query(domain)
}
