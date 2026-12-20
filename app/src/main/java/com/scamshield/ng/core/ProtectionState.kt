package com.scamshield.ng.core

/** Keeps service lifecycle separate from actual network protection. */
data class ProtectionState(
    val serviceRunning: Boolean,
    val dnsQueryProcessed: Boolean = false
) {
    val isProtected: Boolean
        get() = serviceRunning && dnsQueryProcessed

    val statusMessage: String
        get() = when {
            isProtected -> "DNS filtering active for intercepted UDP DNS queries"
            serviceRunning -> "DNS-only VPN running; waiting for a DNS query to be processed"
            else -> "DNS filtering off"
        }
}
