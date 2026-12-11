package com.vaultmesh.app

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.RouteInfo
import android.os.Build
import java.net.Inet4Address

internal data class LanVpnDiagnostics(
    val vpnDetected: Boolean = false,
    val vpnMayInterceptLan: Boolean = false,
)

internal object LanNetworkDiagnostics {
    fun classifyVpnRoutes(
        vpnDetected: Boolean,
        hasDefaultRoute: Boolean,
        hasExcludedPrivateLanRoute: Boolean,
    ): LanVpnDiagnostics {
        if (!vpnDetected) return LanVpnDiagnostics(vpnDetected = false, vpnMayInterceptLan = false)
        return LanVpnDiagnostics(
            vpnDetected = true,
            vpnMayInterceptLan = hasDefaultRoute && !hasExcludedPrivateLanRoute,
        )
    }

    fun inspect(context: Context): LanVpnDiagnostics {
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
            ?: return LanVpnDiagnostics()
        var vpnDetected = false
        var hasDefaultRoute = false
        var hasExcludedPrivateLan = false
        for (network in connectivity.allNetworks) {
            val caps = connectivity.getNetworkCapabilities(network) ?: continue
            if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            vpnDetected = true
            val routes = connectivity.getLinkProperties(network)?.routes.orEmpty()
            for (route in routes) {
                val prefixLength = route.destination.prefixLength
                if (prefixLength == 0) {
                    hasDefaultRoute = true
                }
                if (Build.VERSION.SDK_INT >= 33 && route.type == RouteInfo.RTN_THROW) {
                    val addr = route.destination.address
                    if (addr is Inet4Address && addr.isSiteLocalAddress) {
                        hasExcludedPrivateLan = true
                    }
                }
            }
        }
        return classifyVpnRoutes(
            vpnDetected = vpnDetected,
            hasDefaultRoute = hasDefaultRoute,
            hasExcludedPrivateLanRoute = hasExcludedPrivateLan,
        )
    }
}
