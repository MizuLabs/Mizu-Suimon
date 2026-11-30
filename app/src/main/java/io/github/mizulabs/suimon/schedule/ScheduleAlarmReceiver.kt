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

class ScheduleAlarmReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        Log.i(TAG, "Received alarm action=$action")

        val pendingResult = goAsync()
        val appContext = context.applicationContext
        val attempt = intent.getIntExtra(EXTRA_RECONNECT_ATTEMPT, 1)

        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                val repo = SuimonPreferencesRepository(appContext)
                val now = System.currentTimeMillis()
                repo.clearExpiredOverride(now)
                val prefs = repo.getSnapshot()

                when (action) {
                    ACTION_SCHEDULE_START -> {
                        FocusScheduler.rescheduleAll(appContext, prefs, now)
                        if (FocusSchedulePolicy.shouldVpnBeActive(prefs, now)) {
                            VpnController.startVpn(appContext)
                        }
                    }

                    ACTION_SCHEDULE_END -> {
                        FocusScheduler.rescheduleAll(appContext, prefs, now)
                        if (!FocusSchedulePolicy.shouldVpnBeActive(prefs, now)) {
                            VpnController.stopVpnAuthorized(appContext)
                        }
                    }

                    ACTION_RECONNECT_VPN -> {
                        if (!SuimonStateHolder.authorizedStopInProgress &&
                            FocusSchedulePolicy.shouldVpnBeActive(prefs, now) &&
                            !SuimonVpnService.isTunnelActive
                        ) {
                            Log.i(TAG, "Executing auto-reconnect attempt #$attempt")
                            VpnController.startVpn(
                                context = appContext,
                                isReconnect = true,
                                attempt = attempt,
                            )
                        }
                    }
                }
            } finally {
                pendingResult.finish()
            }
        }
    }

    companion object {
        private const val TAG = "ScheduleAlarmReceiver"
        const val ACTION_SCHEDULE_START = "io.github.mizulabs.suimon.schedule.ACTION_SCHEDULE_START"
        const val ACTION_SCHEDULE_END = "io.github.mizulabs.suimon.schedule.ACTION_SCHEDULE_END"
        const val ACTION_RECONNECT_VPN = "io.github.mizulabs.suimon.schedule.ACTION_RECONNECT_VPN"
        const val EXTRA_RECONNECT_ATTEMPT = "extra_reconnect_attempt"
    }
}
