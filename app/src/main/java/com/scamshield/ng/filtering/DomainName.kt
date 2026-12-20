package com.scamshield.ng.filtering

import java.net.IDN
import java.util.Locale

object DomainName {
    fun normalize(input: String): String {
        val trimmed = input.trim().removeSuffix(".")
        require(trimmed.isNotEmpty()) { "Domain must not be empty" }
        require(trimmed.length <= 1024) { "Domain is too long" }

        val labels = trimmed.split('.')
        require(labels.all { it.isNotEmpty() }) { "Domain contains an empty label" }
        val asciiLabels = labels.map { label ->
            val ascii = if (label.any { it == '_' }) {
                require(label.matches(Regex("[A-Za-z0-9_-]+"))) {
                    "Invalid DNS label: $label"
                }
                label
            } else {
                IDN.toASCII(label, IDN.USE_STD3_ASCII_RULES)
            }.lowercase(Locale.ROOT)
            require(ascii.length <= 63) { "DNS label is too long" }
            require(ascii.first().isLetterOrDigit() || ascii.first() == '_') {
                "Invalid DNS label: $label"
            }
            require(ascii.last().isLetterOrDigit() || ascii.last() == '_') {
                "Invalid DNS label: $label"
            }
            ascii
        }
        val normalized = asciiLabels.joinToString(".")
        require(asciiLabels.sumOf { it.length + 1 } + 1 <= 255) { "Domain is too long" }
        return normalized
    }
}
