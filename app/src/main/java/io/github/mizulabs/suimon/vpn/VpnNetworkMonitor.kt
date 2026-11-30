package io.github.mizulabs.suimon.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.util.Log
import io.github.mizulabs.suimon.data.SuimonPreferencesRepository
import io.github.mizulabs.suimon.data.SuimonStateHolder
import io.github.mizulabs.suimon.schedule.FocusSchedulePolicy
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Monitors active VPN transport networks via [ConnectivityManager.NetworkCallback].
 *
 * When the VPN tunnel drops unexpectedly (for instance, disabled from Android System Settings)
 * while Suimon is inside an active focus schedule or manual focus session, this callback
 * immediately detects the loss and triggers auto-reconnect.
 */
class VpnNetworkMonitor(
    private val context: Context,
    private val preferencesRepository: SuimonPreferencesRepository,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var registered = false

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            Log.d(TAG, "VPN network available: $network")
            if (SuimonVpnService.isTunnelActive) {
                VpnController.cancelPendingReconnect(context)
            }
        }

        override fun onLost(network: Network) {
            Log.w(TAG, "VPN network lost: $network")
            if (SuimonStateHolder.authorizedStopInProgress) {
                Log.d(TAG, "Ignoring VPN network loss during authorized in-app stop")
                return
            }
            // Ignore transient interface swaps while SuimonVpnService is reloading its own config.
            if (SuimonVpnService.isReloadingConfig) {
                Log.d(TAG, "Ignoring VPN network loss during config reload")
                return
            }

            scope.launch {
                val prefs = preferencesRepository.getSnapshot()
                val now = System.currentTimeMillis()
                if (FocusSchedulePolicy.shouldVpnBeActive(prefs, now) && !SuimonVpnService.isTunnelActive) {
                    val nextAttempt = SuimonStateHolder.runtimeState.value.reconnectAttempt + 1
                    Log.i(TAG, "Unexpected VPN disconnect detected via NetworkCallback; scheduling reconnect #$nextAttempt")
                    VpnController.scheduleAutoReconnect(
                        context = context,
                        attempt = nextAttempt,
                    )
                }
            }
        }
    }

    fun register() {
        if (registered) return
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()

        runCatching {
            cm.registerNetworkCallback(request, callback)
            registered = true
            Log.d(TAG, "VpnNetworkMonitor registered")
        }.onFailure { e ->
            Log.e(TAG, "Failed to register VpnNetworkMonitor", e)
        }
    }

    fun unregister() {
        if (!registered) return
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return
        runCatching {
            cm.unregisterNetworkCallback(callback)
        }
        registered = false
    }

    companion object {
        private const val TAG = "VpnNetworkMonitor"
    }
}
