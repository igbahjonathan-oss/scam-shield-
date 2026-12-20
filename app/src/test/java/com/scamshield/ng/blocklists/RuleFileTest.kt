package com.scamshield.ng.blocklists

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RuleFileTest {
    @Test
    fun parsesDocumentedSyntheticTestBlocklist() {
        val input = javaClass.getResource("/test-blocklist.txt")!!.readText()
        val rules = RuleFile.parse(input)

        assertEquals(4, rules.size)
        assertTrue(rules.all { it.domain.endsWith(".test") })
        assertEquals(
            setOf(
                DomainRule.Category.ADVERTISING,
                DomainRule.Category.TRACKING,
                DomainRule.Category.PHISHING,
                DomainRule.Category.MALWARE
            ),
            rules.mapNotNull(DomainRule::category).toSet()
        )
    }

    @Test
    fun parsesHostsFileEntriesAndExplicitAllowRules() {
        val rules = RuleFile.parse(
            """
                0.0.0.0 ads.example.test metrics.example.test
                allow safe.example.test
            """.trimIndent()
        )

        assertEquals(3, rules.size)
        assertEquals(
            setOf("ads.example.test", "metrics.example.test"),
            rules.filterNot(DomainRule::allowed).map(DomainRule::domain).toSet()
        )
        assertTrue(rules.single(DomainRule::allowed).domain == "safe.example.test")
    }

    @Test
    fun customRulesCanBeAddedRemovedAndPersisted() {
        val directory = createTempDir(prefix = "scamshield-rules-")
        try {
            val repository = BlocklistRepository(File(directory, "rules.txt"))
            repository.addCustom("BAD.example.test")
            repository.addAllow("safe.example.test")

            assertEquals(2, repository.load().size)
            assertEquals(
                com.scamshield.ng.filtering.DomainFilter.Decision.BLOCK,
                repository.filter().decide("child.bad.example.test")
            )
            repository.removeCustom("bad.example.test")
            assertEquals(1, repository.load().size)
            repository.removeAllow("safe.example.test")
            assertTrue(repository.load().isEmpty())
        } finally {
            directory.deleteRecursively()
        }
    }
}
