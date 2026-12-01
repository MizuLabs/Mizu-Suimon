package io.github.mizulabs.suimon.schedule

import android.content.Context
import android.util.Log
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import io.github.mizulabs.suimon.data.SuimonPreferencesRepository
import io.github.mizulabs.suimon.data.SuimonStateHolder
import io.github.mizulabs.suimon.vpn.SuimonVpnService
import io.github.mizulabs.suimon.vpn.VpnController

/**
 * Periodic WorkManager safety net that reconciles VPN state with the focus schedule
 * and re-ensures exact AlarmManager boundaries remain registered across OEM doze cycles.
 */
class SuimonWatchdogWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val repository = SuimonPreferencesRepository(applicationContext)
        val now = System.currentTimeMillis()
        repository.clearExpiredOverride(now)
        val prefs = repository.getSnapshot()

        FocusScheduler.rescheduleAll(applicationContext, prefs, now)

        val shouldBeActive = FocusSchedulePolicy.shouldVpnBeActive(prefs, now)
        if (shouldBeActive && !SuimonVpnService.isTunnelActive && !SuimonStateHolder.authorizedStopInProgress) {
            Log.i(TAG, "Watchdog detected VPN inactive during focus window; restarting service.")
            VpnController.startVpn(applicationContext, isReconnect = true, attempt = 1)
        } else if (!shouldBeActive && SuimonVpnService.isTunnelActive &&
            !SuimonStateHolder.runtimeState.value.isStandbyPassThrough
        ) {
            Log.i(TAG, "Watchdog detected VPN still active outside focus window; stopping gracefully.")
            VpnController.stopVpnAuthorized(applicationContext)
        }

        return Result.success()
    }

    companion object {
        private const val TAG = "SuimonWatchdogWorker"
    }
}
