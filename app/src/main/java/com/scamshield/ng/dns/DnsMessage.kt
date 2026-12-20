package com.scamshield.ng.dns

import com.scamshield.ng.filtering.DomainName
import java.nio.charset.StandardCharsets

data class DnsQuery(
    val id: Int,
    val flags: Int,
    val domain: String,
    val type: Int,
    val recordClass: Int,
    internal val question: ByteArray
)

class DnsFormatException(message: String) : Exception(message)

object DnsMessage {
    private const val HEADER_SIZE = 12
    private const val MAX_UDP_MESSAGE_SIZE = 65_507

    fun parseQuery(packet: ByteArray): DnsQuery {
        if (packet.size < HEADER_SIZE || packet.size > MAX_UDP_MESSAGE_SIZE) {
            throw DnsFormatException("Invalid DNS message size")
        }
        val flags = u16(packet, 2)
        if (flags and 0x8000 != 0 || flags and 0x7800 != 0) {
            throw DnsFormatException("Expected a standard DNS query")
        }
        if (u16(packet, 4) != 1) {
            throw DnsFormatException("DNS query must contain exactly one question")
        }

        val name = readName(packet, HEADER_SIZE, allowCompression = false)
        val typeOffset = name.nextOffset
        if (typeOffset + 4 > packet.size) throw DnsFormatException("Truncated DNS question")
        val type = u16(packet, typeOffset)
        val recordClass = u16(packet, typeOffset + 2)
        val normalized = try {
            DomainName.normalize(name.value)
        } catch (exception: IllegalArgumentException) {
            throw DnsFormatException("Invalid queried domain")
        }
        return DnsQuery(
            id = u16(packet, 0),
            flags = flags,
            domain = normalized,
            type = type,
            recordClass = recordClass,
            question = packet.copyOfRange(HEADER_SIZE, typeOffset + 4)
        )
    }

    fun buildBlockedResponse(query: DnsQuery): ByteArray =
        buildErrorResponse(query, rcode = 3)

    fun buildServerFailure(query: DnsQuery): ByteArray =
        buildErrorResponse(query, rcode = 2)

    fun buildFormatError(packet: ByteArray): ByteArray {
        val id = if (packet.size >= 2) u16(packet, 0) else 0
        val queryFlags = if (packet.size >= 4) u16(packet, 2) else 0
        return header(
            id = id,
            flags = (queryFlags and 0x0110) or 0x8081,
            questionCount = 0
        )
    }

    fun validateResponse(response: ByteArray, query: DnsQuery): Boolean {
        if (response.size < HEADER_SIZE || response.size > MAX_UDP_MESSAGE_SIZE) return false
        if (u16(response, 0) != query.id || u16(response, 4) != 1) return false
        val flags = u16(response, 2)
        if (flags and 0x8000 == 0 || flags and 0x7800 != 0) return false
        return try {
            val name = readName(response, HEADER_SIZE, allowCompression = true)
            val offset = name.nextOffset
            offset + 4 <= response.size &&
                DomainName.normalize(name.value) == query.domain &&
                u16(response, offset) == query.type &&
                u16(response, offset + 2) == query.recordClass
        } catch (_: DnsFormatException) {
            false
        } catch (_: IllegalArgumentException) {
            false
        }
    }

    private fun buildErrorResponse(query: DnsQuery, rcode: Int): ByteArray {
        val flags = (query.flags and 0x0110) or 0x8080 or rcode
        val response = header(query.id, flags, questionCount = 1, question = query.question)
        return response
    }

    private fun header(
        id: Int,
        flags: Int,
        questionCount: Int,
        question: ByteArray = byteArrayOf()
    ): ByteArray {
        val response = ByteArray(HEADER_SIZE + question.size)
        putU16(response, 0, id)
        putU16(response, 2, flags)
        putU16(response, 4, questionCount)
        response[6] = 0
        response[7] = 0
        response[8] = 0
        response[9] = 0
        response[10] = 0
        response[11] = 0
        question.copyInto(response, HEADER_SIZE)
        return response
    }

    private data class ParsedName(val value: String, val nextOffset: Int)

    private fun readName(packet: ByteArray, start: Int, allowCompression: Boolean): ParsedName {
        val labels = ArrayList<String>()
        val visited = HashSet<Int>()
        var cursor = start
        var nextOffset = -1
        var wireLength = 1
        var hops = 0

        while (true) {
            if (cursor >= packet.size) throw DnsFormatException("Truncated DNS name")
            val length = packet[cursor].toInt() and 0xff
            if (length == 0) {
                if (nextOffset == -1) nextOffset = cursor + 1
                break
            }
            if (length and 0xc0 == 0xc0) {
                if (!allowCompression || cursor + 1 >= packet.size) {
                    throw DnsFormatException("Invalid DNS compression pointer")
                }
                val target = ((length and 0x3f) shl 8) or (packet[cursor + 1].toInt() and 0xff)
                if (target >= cursor || target >= packet.size || !visited.add(target) || ++hops > 16) {
                    throw DnsFormatException("Invalid DNS compression target")
                }
                if (nextOffset == -1) nextOffset = cursor + 2
                cursor = target
                continue
            }
            if (length > 63 || length and 0xc0 != 0 || cursor + 1 + length > packet.size) {
                throw DnsFormatException("Invalid DNS label")
            }
            wireLength += length + 1
            if (wireLength > 255) throw DnsFormatException("DNS name is too long")
            val bytes = packet.copyOfRange(cursor + 1, cursor + 1 + length)
            if (bytes.any { (it.toInt() and 0xff) !in 0x21..0x7e || it == '.'.code.toByte() }) {
                throw DnsFormatException("Unsupported DNS label encoding")
            }
            labels.add(String(bytes, StandardCharsets.US_ASCII))
            cursor += length + 1
        }
        if (labels.isEmpty()) throw DnsFormatException("Root DNS query is not supported")
        return ParsedName(labels.joinToString("."), nextOffset)
    }

    private fun u16(bytes: ByteArray, offset: Int): Int =
        ((bytes[offset].toInt() and 0xff) shl 8) or (bytes[offset + 1].toInt() and 0xff)

    private fun putU16(bytes: ByteArray, offset: Int, value: Int) {
        bytes[offset] = (value ushr 8).toByte()
        bytes[offset + 1] = value.toByte()
    }
}
