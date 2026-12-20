package com.scamshield.ng.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsMessageTest {
    @Test
    fun parsesAndNormalizesDnsQuestion() {
        val query = DnsMessage.parseQuery(query("Ads.Example.TEST"))

        assertEquals(0x1234, query.id)
        assertEquals("ads.example.test", query.domain)
        assertEquals(1, query.type)
        assertEquals(1, query.recordClass)
    }

    @Test
    fun buildsValidNxDomainResponseWithOriginalQuestion() {
        val request = query("blocked.example.test")
        val parsed = DnsMessage.parseQuery(request)
        val response = DnsMessage.buildBlockedResponse(parsed)

        assertTrue(DnsMessage.validateResponse(response, parsed))
        assertEquals(3, response[3].toInt() and 0x0f)
        assertEquals(1, response[5].toInt() and 0xff)
        assertEquals(0, response[7].toInt() and 0xff)
    }

    @Test
    fun rejectsTruncatedAndCompressedQueries() {
        val valid = query("example.test")
        assertFormatError(valid.copyOf(valid.size - 1))

        val compressedName = valid.copyOf().also {
            it[12] = 0xc0.toByte()
            it[13] = 12
        }
        assertFormatError(compressedName)
    }

    @Test
    fun rejectsUnsupportedHeaderAndQuestionCount() {
        val response = query("example.test").also { it[2] = 0x80.toByte() }
        assertFormatError(response)

        val multipleQuestions = query("example.test").also { it[5] = 2 }
        assertFormatError(multipleQuestions)
    }

    @Test
    fun rejectsMismatchedUpstreamResponse() {
        val request = query("example.test")
        val parsed = DnsMessage.parseQuery(request)
        val wrongName = query("other.test").also {
            it[2] = 0x81.toByte()
            it[3] = 0x80.toByte()
        }

        assertFalse(DnsMessage.validateResponse(wrongName, parsed))
    }

    private fun assertFormatError(packet: ByteArray) {
        try {
            DnsMessage.parseQuery(packet)
            throw AssertionError("Expected malformed DNS packet to be rejected")
        } catch (_: DnsFormatException) {
            // Expected.
        }
    }

    companion object {
        fun query(domain: String): ByteArray {
            val labels = domain.split('.')
            val nameSize = labels.sumOf { it.length + 1 } + 1
            return ByteArray(12 + nameSize + 4).also { packet ->
                packet[0] = 0x12
                packet[1] = 0x34
                packet[2] = 0x01
                packet[3] = 0x00
                packet[5] = 1
                var cursor = 12
                labels.forEach { label ->
                    packet[cursor++] = label.length.toByte()
                    label.toByteArray(Charsets.US_ASCII).copyInto(packet, cursor)
                    cursor += label.length
                }
                packet[cursor++] = 0
                packet[cursor++] = 0
                packet[cursor++] = 1
                packet[cursor++] = 0
                packet[cursor] = 1
            }
        }
    }
}
