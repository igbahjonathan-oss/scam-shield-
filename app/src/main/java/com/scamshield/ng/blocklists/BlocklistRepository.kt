package com.scamshield.ng.blocklists

import com.scamshield.ng.filtering.DomainFilter
import com.scamshield.ng.filtering.DomainName
import java.io.File
import java.io.IOException

class BlocklistRepository(private val file: File) {
    @Synchronized
    fun load(): List<DomainRule> =
        if (!file.exists()) emptyList() else RuleFile.parse(file.readText())

    @Synchronized
    fun importLocalFile(source: File) {
        require(source.isFile) { "Blocklist source must be a local file" }
        if (source.length() > MAX_RULE_FILE_CHARS.toLong()) {
            throw IOException("Local blocklist file is too large")
        }
        importLocalText(source.readText())
    }

    @Synchronized
    fun importLocalText(contents: String) {
        if (contents.length > MAX_RULE_FILE_CHARS) throw IOException("Local blocklist file is too large")
        write(RuleFile.parse(contents))
    }

    @Synchronized
    fun addCustom(domain: String) {
        val normalized = DomainName.normalize(domain)
        val rules = load().filterNot {
            it.domain == normalized && it.category == DomainRule.Category.CUSTOM && !it.allowed
        } + DomainRule(normalized, DomainRule.Category.CUSTOM)
        write(rules)
    }

    @Synchronized
    fun removeCustom(domain: String) {
        val normalized = DomainName.normalize(domain)
        write(load().filterNot {
            it.domain == normalized && it.category == DomainRule.Category.CUSTOM && !it.allowed
        })
    }

    @Synchronized
    fun addAllow(domain: String) {
        val normalized = DomainName.normalize(domain)
        write(load().filterNot { it.domain == normalized && it.allowed } +
            DomainRule(normalized, category = null, allowed = true))
    }

    @Synchronized
    fun removeAllow(domain: String) {
        val normalized = DomainName.normalize(domain)
        write(load().filterNot { it.domain == normalized && it.allowed })
    }

    @Synchronized
    fun filter(): DomainFilter {
        val rules = load()
        return DomainFilter.fromRules(
            blockedDomains = rules.filterNot { it.allowed }.map(DomainRule::domain),
            allowedDomains = rules.filter(DomainRule::allowed).map(DomainRule::domain)
        )
    }

    private fun write(rules: List<DomainRule>) {
        val parent = file.absoluteFile.parentFile
        if (!parent.exists() && !parent.mkdirs()) throw IOException("Could not create blocklist directory")
        val temporary = File(parent, "${file.name}.tmp")
        try {
            temporary.writeText(RuleFile.serialize(rules))
            if (!temporary.renameTo(file)) throw IOException("Could not replace local blocklist file")
        } finally {
            if (temporary.exists() && !temporary.delete()) {
                throw IOException("Could not remove temporary blocklist file")
            }
        }
    }

    companion object {
        const val DIRECTORY_NAME = "blocklists"
        const val FILE_NAME = "rules.txt"
        const val MAX_RULE_FILE_CHARS = 1_000_000
    }
}
