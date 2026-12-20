package com.scamshield.ng.core

/** Reconciles persisted state with the service state Android reports as active. */
object VpnServiceLifecycle {
    fun reconcile(actualServiceRunning: Boolean): Boolean = actualServiceRunning
}
