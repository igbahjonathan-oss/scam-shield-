package com.scamshield.ng.blocklists

import com.scamshield.ng.filtering.DomainName
import java.util.Locale

data class DomainRule(
    val domain: String,
    val category: Category?,
    val allowed: Boolean = false
) {
    enum class Category(val fileName: String) {
        ADVERTISING("advertising"),
        TRACKING("tracking"),
        PHISHING("phishing"),
        MALWARE("malware"),
        CUSTOM("custom");

        companion object {
            fun parse(value: String): Category? =
                entries.firstOrNull { it.fileName == value.lowercase(Locale.ROOT) }
        }
    }
}

class RuleFileFormatException(message: String) : Exception(message)

object RuleFile {
    fun parse(contents: String): List<DomainRule> {
        val rules = LinkedHashSet<DomainRule>()
        contents.lineSequence().forEachIndexed { index, original ->
            val line = original.removePrefix("\uFEFF").substringBefore('#').trim()
            if (line.isEmpty()) return@forEachIndexed
            val fields = line.split(Regex("\\s+"))
            val parsed = try {
                parseFields(fields)
            } catch (exception: IllegalArgumentException) {
                throw RuleFileFormatException("Invalid rule on line ${index + 1}: ${exception.message}")
            }
            rules.addAll(parsed)
        }
        return rules.toList()
    }

    fun serialize(rules: Collection<DomainRule>): String = buildString {
        rules.forEach { rule ->
            if (rule.allowed) append("allow ")
            else append("${rule.category?.fileName ?: "custom"} ")
            append(rule.domain)
            append('\n')
        }
    }

    private fun parseFields(fields: List<String>): List<DomainRule> {
        val first = fields.first().lowercase(Locale.ROOT)
        if (first == "allow") {
            require(fields.size == 2) { "allow rule must have one domain" }
            return listOf(DomainRule(DomainName.normalize(fields[1]), category = null, allowed = true))
        }
        DomainRule.Category.parse(first)?.let { category ->
            require(fields.size == 2) { "categorized rule must have one domain" }
            return listOf(DomainRule(DomainName.normalize(fields[1]), category))
        }
        if (isLoopbackAddress(first)) {
            require(fields.size >= 2) { "hosts entry has no domains" }
            return fields.drop(1).map { domain ->
                DomainRule(DomainName.normalize(domain), DomainRule.Category.CUSTOM)
            }
        }
        require(fields.size == 1) { "unrecognized rule format" }
        return listOf(DomainRule(DomainName.normalize(fields[0]), DomainRule.Category.CUSTOM))
    }

    private fun isLoopbackAddress(value: String): Boolean =
        value == "0.0.0.0" || value == "127.0.0.1" || value == "::" || value == "::1"
}
