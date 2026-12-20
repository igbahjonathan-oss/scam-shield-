package com.scamshield.ng.filtering

import org.junit.Assert.assertEquals
import org.junit.Test

class DomainFilterTest {
    @Test
    fun normalizesInternationalizedDomainsAndTrailingDot() {
        assertEquals("xn--bcher-kva.example", DomainName.normalize("Bücher.Example."))
    }

    @Test
    fun rejectsEmptyAndInvalidDomainLabels() {
        listOf("", "example..test", "-bad.test", "bad label.test").forEach { input ->
            try {
                DomainName.normalize(input)
                throw AssertionError("Expected invalid domain: $input")
            } catch (_: IllegalArgumentException) {
                // Expected.
            }
        }
    }

    @Test
    fun matchesExactAndSubdomainsButNotSuffixLookalikes() {
        val filter = DomainFilter.fromRules(
            blockedDomains = listOf("ads.example.test"),
            allowedDomains = emptyList()
        )

        assertEquals(DomainFilter.Decision.BLOCK, filter.decide("ads.example.test"))
        assertEquals(DomainFilter.Decision.BLOCK, filter.decide("img.ads.example.test"))
        assertEquals(DomainFilter.Decision.ALLOW, filter.decide("badads.example.test"))
    }

    @Test
    fun allowlistTakesPrecedenceOverBlocklist() {
        val filter = DomainFilter.fromRules(
            blockedDomains = listOf("example.test"),
            allowedDomains = listOf("safe.example.test")
        )

        assertEquals(DomainFilter.Decision.ALLOW, filter.decide("safe.example.test"))
        assertEquals(DomainFilter.Decision.ALLOW, filter.decide("child.safe.example.test"))
        assertEquals(DomainFilter.Decision.BLOCK, filter.decide("other.example.test"))
    }
}
