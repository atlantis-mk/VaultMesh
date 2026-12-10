package com.vaultmesh.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LanNetworkDiagnosticsTest {
    @Test
    fun noVpnReportsNoInterception() {
        val result = LanNetworkDiagnostics.classifyVpnRoutes(
            vpnDetected = false,
            hasDefaultRoute = true,
            hasExcludedPrivateLanRoute = false,
        )
        assertFalse(result.vpnDetected)
        assertFalse(result.vpnMayInterceptLan)
    }

    @Test
    fun fullTunnelVpnWithoutPrivateExclusionFlagsPossibleInterception() {
        val result = LanNetworkDiagnostics.classifyVpnRoutes(
            vpnDetected = true,
            hasDefaultRoute = true,
            hasExcludedPrivateLanRoute = false,
        )
        assertTrue(result.vpnDetected)
        assertTrue(result.vpnMayInterceptLan)
    }

    @Test
    fun vpnWithExplicitPrivateLanExclusionDoesNotWarn() {
        val result = LanNetworkDiagnostics.classifyVpnRoutes(
            vpnDetected = true,
            hasDefaultRoute = true,
            hasExcludedPrivateLanRoute = true,
        )
        assertTrue(result.vpnDetected)
        assertFalse(result.vpnMayInterceptLan)
    }
}
