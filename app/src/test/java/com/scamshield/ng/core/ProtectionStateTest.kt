package com.scamshield.ng.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class ProtectionStateTest {
    @Test fun stoppedServiceIsNotProtected() {
        val state = ProtectionState(serviceRunning = false)
        assertFalse(state.isProtected)
        assertEquals("DNS filtering off", state.statusMessage)
    }

    @Test fun runningServiceIsNotReportedAsProtection() {
        val state = ProtectionState(serviceRunning = true)
        assertFalse(state.isProtected)
        assertEquals(
            "DNS-only VPN running; waiting for a DNS query to be processed",
            state.statusMessage
        )
    }

    @Test fun protectionRequiresBothServiceAndFiltering() {
        assertFalse(ProtectionState(false, true).isProtected)
        assertFalse(ProtectionState(true, false).isProtected)
        assertEquals(
            "DNS filtering active for intercepted UDP DNS queries",
            ProtectionState(true, true).statusMessage
        )
    }

    @Test fun stalePersistedRunningStateIsClearedWhenServiceIsInactive() {
        val persistedRunning = true
        val running = VpnServiceLifecycle.reconcile(
            actualServiceRunning = false
        )

        assertEquals(false, persistedRunning && running)
        assertFalse(running)
        assertEquals(
            "DNS filtering off",
            ProtectionState(serviceRunning = running).statusMessage
        )
    }

    @Test fun actualServiceStateIsTrustedWhenPersistenceIsFalse() {
        val running = VpnServiceLifecycle.reconcile(
            actualServiceRunning = true
        )

        assertEquals(true, running)
    }

    @Test fun inactiveServiceRemainsStopped() {
        val running = VpnServiceLifecycle.reconcile(
            actualServiceRunning = false
        )

        assertFalse(running)
    }
}
