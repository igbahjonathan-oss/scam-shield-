package com.scamshield.ng.vpn

import com.scamshield.ng.dns.DnsFormatException
import com.scamshield.ng.dns.DnsMessage
import com.scamshield.ng.dns.DnsQuery
import com.scamshield.ng.dns.IpPacketFormatException
import com.scamshield.ng.dns.IpUdpPacket
import com.scamshield.ng.filtering.DomainFilter
import java.io.IOException

fun interface DnsResolver {
    @Throws(IOException::class)
    fun resolve(query: ByteArray, parsedQuery: DnsQuery): ByteArray
}

data class ProcessedDnsPacket(
    val packet: ByteArray,
    val domain: String?,
    val blocked: Boolean,
    val validQuery: Boolean
)

class DnsPacketProcessor(
    private val filter: () -> DomainFilter,
    private val resolver: DnsResolver,
    private val onUpstreamFailure: (IOException) -> Unit = {}
) {
    @Throws(IpPacketFormatException::class)
    fun process(packet: ByteArray): ProcessedDnsPacket {
        val datagram = IpUdpPacket.parse(packet)
        if (datagram.destinationPort != DNS_PORT) {
            throw IpPacketFormatException("Packet to DNS endpoint is not UDP port 53")
        }

        val query = try {
            DnsMessage.parseQuery(datagram.payload)
        } catch (_: DnsFormatException) {
            return ProcessedDnsPacket(
                datagram.reply(DnsMessage.buildFormatError(datagram.payload)),
                domain = null,
                blocked = false,
                validQuery = false
            )
        }

        if (query.recordClass == DNS_CLASS_IN && filter().decide(query.domain) == DomainFilter.Decision.BLOCK) {
            return ProcessedDnsPacket(
                datagram.reply(DnsMessage.buildBlockedResponse(query)),
                domain = query.domain,
                blocked = true,
                validQuery = true
            )
        }

        val response = try {
            resolver.resolve(datagram.payload, query)
        } catch (exception: IOException) {
            onUpstreamFailure(exception)
            null
        }
        val validResponse = response?.takeIf { DnsMessage.validateResponse(it, query) }
        if (response != null && validResponse == null) {
            onUpstreamFailure(IOException("Upstream DNS response did not match its query"))
        }
        return ProcessedDnsPacket(
            datagram.reply(validResponse ?: DnsMessage.buildServerFailure(query)),
            domain = query.domain,
            blocked = false,
            validQuery = true
        )
    }

    companion object {
        private const val DNS_PORT = 53
        private const val DNS_CLASS_IN = 1
    }
}
