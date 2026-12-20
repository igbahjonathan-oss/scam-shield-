package com.scamshield.ng.filtering

data class DomainFilter(
    val blockedDomains: Set<String>,
    val allowedDomains: Set<String>
) {
    fun decide(input: String): Decision {
        val domain = DomainName.normalize(input)
        if (matches(domain, allowedDomains)) return Decision.ALLOW
        if (matches(domain, blockedDomains)) return Decision.BLOCK
        return Decision.ALLOW
    }

    private fun matches(domain: String, rules: Set<String>): Boolean {
        var candidate = domain
        while (true) {
            if (candidate in rules) return true
            val dot = candidate.indexOf('.')
            if (dot < 0) return false
            candidate = candidate.substring(dot + 1)
        }
    }

    enum class Decision { ALLOW, BLOCK }

    companion object {
        fun fromRules(blockedDomains: Collection<String>, allowedDomains: Collection<String>): DomainFilter =
            DomainFilter(
                blockedDomains.map { DomainName.normalize(it) }.toCollection(LinkedHashSet()),
                allowedDomains.map { DomainName.normalize(it) }.toCollection(LinkedHashSet())
            )
    }
}
