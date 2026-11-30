package io.github.mizulabs.suimon.schedule

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.SystemClock
import android.util.Log
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import io.github.mizulabs.suimon.data.SuimonPreferences
import io.github.mizulabs.suimon.vpn.SuimonVpnService
import io.github.mizulabs.suimon.vpn.VpnController
import java.util.concurrent.TimeUnit

object FocusScheduler {
    private const val TAG = "FocusScheduler"
    private const val REQUEST_CODE_START = 2001
    private const val REQUEST_CODE_END = 2002
    private const val REQUEST_CODE_PERIODIC_WATCHDOG = 2003
    private const val WATCHDOG_WORK_NAME = "suimon_focus_watchdog"
    private const val PERIODIC_WATCHDOG_INTERVAL_MS = 15L * 60L * 1000L

    fun canScheduleExactAlarms(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return true
        val alarmManager = context.getSystemService(AlarmManager::class.java) ?: return false
        return alarmManager.canScheduleExactAlarms()
    }

    fun rescheduleAll(context: Context, prefs: SuimonPreferences, nowMillis: Long = System.currentTimeMillis()) {
        val appContext = context.applicationContext
        val alarmManager = appContext.getSystemService(AlarmManager::class.java)

        if (alarmManager != null) {
            if (prefs.scheduleEnabled) {
                val nextStart = FocusSchedulePolicy.nextWindowStartMillis(nowMillis, prefs)
                val nextEnd = FocusSchedulePolicy.currentWindowEndMillis(nowMillis, prefs)

                scheduleExactRtcAlarm(
                    alarmManager = alarmManager,
                    context = appContext,
                    triggerAtMillis = nextStart,
                    action = ScheduleAlarmReceiver.ACTION_SCHEDULE_START,
                    requestCode = REQUEST_CODE_START,
                )
                scheduleExactRtcAlarm(
                    alarmManager = alarmManager,
                    context = appContext,
                    triggerAtMillis = nextEnd,
                    action = ScheduleAlarmReceiver.ACTION_SCHEDULE_END,
                    requestCode = REQUEST_CODE_END,
                )
                Log.i(TAG, "Scheduled focus alarms: start=$nextStart end=$nextEnd")
            } else {
                alarmManager.cancel(buildBoundaryPendingIntent(appContext, ScheduleAlarmReceiver.ACTION_SCHEDULE_START, REQUEST_CODE_START))
                alarmManager.cancel(buildBoundaryPendingIntent(appContext, ScheduleAlarmReceiver.ACTION_SCHEDULE_END, REQUEST_CODE_END))
                Log.i(TAG, "Cancelled focus schedule alarms (schedule disabled)")
            }
        }

        if (prefs.scheduleEnabled || prefs.manualFocusActive) {
            enqueueWatchdog(appContext)
            if (alarmManager != null) {
                schedulePeriodicWatchdogAlarm(alarmManager, appContext)
            }
        } else {
            WorkManager.getInstance(appContext).cancelUniqueWork(WATCHDOG_WORK_NAME)
            alarmManager?.cancel(buildPeriodicWatchdogPendingIntent(appContext))
        }
    }

    fun syncVpnWithPolicy(context: Context, prefs: SuimonPreferences, nowMillis: Long = System.currentTimeMillis()) {
        val shouldBeActive = FocusSchedulePolicy.shouldVpnBeActive(prefs, nowMillis)
        if (shouldBeActive) {
            if (!SuimonVpnService.isTunnelActive) {
                VpnController.startVpn(context)
            }
        } else {
            if (SuimonVpnService.isTunnelActive) {
                VpnController.stopVpnAuthorized(context)
            }
        }
    }

    private fun enqueueWatchdog(context: Context) {
        val workRequest = PeriodicWorkRequestBuilder<SuimonWatchdogWorker>(
            15,
            TimeUnit.MINUTES,
        ).build()

        WorkManager.getInstance(context).enqueueUniquePeriodicWork(
            WATCHDOG_WORK_NAME,
            ExistingPeriodicWorkPolicy.KEEP,
            workRequest,
        )
    }

    private fun schedulePeriodicWatchdogAlarm(alarmManager: AlarmManager, context: Context) {
        val pendingIntent = buildPeriodicWatchdogPendingIntent(context)
        val triggerAtElapsed = SystemClock.elapsedRealtime() + PERIODIC_WATCHDOG_INTERVAL_MS
        val canExact = canScheduleExactAlarms(context)
        try {
            if (canExact) {
                alarmManager.setExactAndAllowWhileIdle(
                    AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    triggerAtElapsed,
                    pendingIntent,
                )
            } else {
                alarmManager.setAndAllowWhileIdle(
                    AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    triggerAtElapsed,
                    pendingIntent,
                )
            }
        } catch (_: SecurityException) {
            alarmManager.setAndAllowWhileIdle(
                AlarmManager.ELAPSED_REALTIME_WAKEUP,
                triggerAtElapsed,
                pendingIntent,
            )
        }
    }

    private fun scheduleExactRtcAlarm(
        alarmManager: AlarmManager,
        context: Context,
        triggerAtMillis: Long,
        action: String,
        requestCode: Int,
    ) {
        val pendingIntent = buildBoundaryPendingIntent(context, action, requestCode)
        val canExact = canScheduleExactAlarms(context)
        try {
            if (canExact) {
                alarmManager.setExactAndAllowWhileIdle(
                    AlarmManager.RTC_WAKEUP,
                    triggerAtMillis,
                    pendingIntent,
                )
            } else {
                alarmManager.setAndAllowWhileIdle(
                    AlarmManager.RTC_WAKEUP,
                    triggerAtMillis,
                    pendingIntent,
                )
            }
        } catch (se: SecurityException) {
            Log.w(TAG, "Exact alarm permission unavailable; falling back to setAndAllowWhileIdle", se)
            alarmManager.setAndAllowWhileIdle(
                AlarmManager.RTC_WAKEUP,
                triggerAtMillis,
                pendingIntent,
            )
        }
    }

    private fun buildBoundaryPendingIntent(
        context: Context,
        action: String,
        requestCode: Int,
    ): PendingIntent {
        val intent = Intent(context, ScheduleAlarmReceiver::class.java).apply {
            this.action = action
        }
        return PendingIntent.getBroadcast(
            context,
            requestCode,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    private fun buildPeriodicWatchdogPendingIntent(context: Context): PendingIntent {
        val intent = Intent(context, WatchdogReceiver::class.java).apply {
            action = WatchdogReceiver.ACTION_PERIODIC_WATCHDOG
        }
        return PendingIntent.getBroadcast(
            context,
            REQUEST_CODE_PERIODIC_WATCHDOG,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }
}
