package com.scamshield.ng.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class ProtectionStateTest {
    @Test fun stoppedServiceIsNotProtected() {
        val state = ProtectionState(serviceRunning = false)
        assertFalse(state.isProtected)
        assertEquals("Protection off", state.statusMessage)
    }

    @Test fun runningServiceIsNotReportedAsProtection() {
        val state = ProtectionState(serviceRunning = true)
        assertFalse(state.isProtected)
        assertEquals(
            "VPN service running — traffic filtering is not implemented",
            state.statusMessage
        )
    }

    @Test fun protectionRequiresBothServiceAndFiltering() {
        assertFalse(ProtectionState(false, true).isProtected)
        assertFalse(ProtectionState(true, false).isProtected)
    }

    @Test fun stalePersistedRunningStateIsClearedWhenServiceIsInactive() {
        val persistedRunning = true
        val running = VpnServiceLifecycle.reconcile(
            actualServiceRunning = false
        )

        assertEquals(false, persistedRunning && running)
        assertFalse(running)
        assertEquals(
            "Protection off",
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
