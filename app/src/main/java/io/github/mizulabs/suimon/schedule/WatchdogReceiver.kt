package io.github.mizulabs.suimon.schedule

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import io.github.mizulabs.suimon.data.SuimonPreferencesRepository
import io.github.mizulabs.suimon.data.SuimonStateHolder
import io.github.mizulabs.suimon.vpn.SuimonVpnService
import io.github.mizulabs.suimon.vpn.VpnController
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Self-healing Watchdog & Restart receiver triggered by:
 * - [SuimonVpnService.onTaskRemoved] / [SuimonVpnService.onDestroy] / [SuimonVpnService.onRevoke]
 *   via [AlarmManager.setExactAndAllowWhileIdle] or direct explicit broadcast.
 * - Periodic AlarmManager watchdog heartbeat every 15 minutes (companion to WorkManager).
 */
class WatchdogReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != ACTION_RESTART_VPN_NOW && action != ACTION_PERIODIC_WATCHDOG) return

        Log.i(TAG, "WatchdogReceiver triggered action=$action")
        val pendingResult = goAsync()
        val appContext = context.applicationContext
        val attempt = intent.getIntExtra(EXTRA_ATTEMPT, 1)

        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                val repo = SuimonPreferencesRepository(appContext)
                val now = System.currentTimeMillis()
                repo.clearExpiredOverride(now)
                val prefs = repo.getSnapshot()

                if (action == ACTION_PERIODIC_WATCHDOG) {
                    FocusScheduler.rescheduleAll(appContext, prefs, now)
                }

                val shouldRun = FocusSchedulePolicy.shouldVpnBeActive(prefs, now)
                if (shouldRun && !SuimonVpnService.isTunnelActive && !SuimonStateHolder.authorizedStopInProgress) {
                    Log.i(TAG, "Self-healing watchdog restarting SuimonVpnService (attempt #$attempt)")
                    VpnController.startVpn(
                        context = appContext,
                        isReconnect = true,
                        attempt = attempt,
                    )
                } else if (!shouldRun && SuimonVpnService.isTunnelActive &&
                    !SuimonStateHolder.runtimeState.value.isStandbyPassThrough
                ) {
                    Log.i(TAG, "Watchdog stopping VPN outside active focus window")
                    VpnController.stopVpnAuthorized(appContext)
                }
            } finally {
                pendingResult.finish()
            }
        }
    }

    companion object {
        private const val TAG = "WatchdogReceiver"
        const val ACTION_RESTART_VPN_NOW = "io.github.mizulabs.suimon.schedule.ACTION_RESTART_VPN_NOW"
        const val ACTION_PERIODIC_WATCHDOG = "io.github.mizulabs.suimon.schedule.ACTION_PERIODIC_WATCHDOG"
        const val EXTRA_ATTEMPT = "extra_attempt"
    }
}
