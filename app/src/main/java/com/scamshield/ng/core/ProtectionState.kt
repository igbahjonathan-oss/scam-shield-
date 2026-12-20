package com.scamshield.ng.core

/** Keeps service lifecycle separate from actual network protection. */
data class ProtectionState(
    val serviceRunning: Boolean,
    val trafficFilteringEnabled: Boolean = false
) {
    val isProtected: Boolean
        get() = serviceRunning && trafficFilteringEnabled

    val statusMessage: String
        get() = when {
            isProtected -> "Protection active"
            serviceRunning -> "VPN service running — traffic filtering is not implemented"
            else -> "Protection off"
        }
}
