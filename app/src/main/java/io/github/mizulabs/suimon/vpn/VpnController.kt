package io.github.mizulabs.suimon.vpn

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.OutOfQuotaPolicy
import androidx.work.WorkManager
import io.github.mizulabs.suimon.MainActivity
import io.github.mizulabs.suimon.R
import io.github.mizulabs.suimon.admin.DeviceAdminHelper
import io.github.mizulabs.suimon.data.GateStatus
import io.github.mizulabs.suimon.data.SuimonStateHolder
import io.github.mizulabs.suimon.schedule.ScheduleAlarmReceiver
import io.github.mizulabs.suimon.schedule.SuimonWatchdogWorker
import io.github.mizulabs.suimon.schedule.WatchdogReceiver
import io.github.mizulabs.suimon.ui.i18n.withAppLanguage
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

object VpnController {
    private const val TAG = "VpnController"
    private const val REQUEST_CODE_RECONNECT = 3001
    private const val REQUEST_CODE_WATCHDOG_RESTART = 3002
    private const val RECOVERY_WORK_NAME = "suimon_immediate_recovery"
    private const val RECONNECT_DEBOUNCE_MS = 1_000L
    private val RECONNECT_BACKOFF_MS = longArrayOf(1_000L, 2_200L, 4_000L, 6_000L, 10_000L)
    private val lastReconnectScheduledMs = AtomicLong(0L)

    fun hasVpnPermission(context: Context): Boolean {
        return VpnService.prepare(context) == null
    }

    fun startVpn(
        context: Context,
        isReconnect: Boolean = false,
        attempt: Int = 0,
    ): Boolean {
        val appContext = context.applicationContext
        if (!hasVpnPermission(appContext)) {
            Log.w(TAG, "Cannot start VPN: VpnService.prepare() requires user consent")
            val localized = appContext.withAppLanguage(SuimonStateHolder.currentLanguage)
            SuimonStateHolder.setNeedsPermission(
                localized.getString(R.string.status_note_vpn_revoked),
            )
            if (isReconnect) {
                launchRecoveryUiNow(appContext)
            } else {
                SuimonNotifications.showPermissionRequiredAlert(appContext)
            }
            return false
        }

        SuimonStateHolder.authorizedStopInProgress = false
        SuimonNotifications.cancelPermissionAlert(appContext)
        cancelPendingReconnect(appContext)

        val intent = Intent(appContext, SuimonVpnService::class.java).apply {
            action = if (isReconnect) {
                SuimonVpnService.ACTION_RECONNECT
            } else {
                SuimonVpnService.ACTION_START
            }
            putExtra(SuimonVpnService.EXTRA_RECONNECT_ATTEMPT, attempt)
        }

        return try {
            ContextCompat.startForegroundService(appContext, intent)
            true
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start SuimonVpnService", e)
            scheduleAutoReconnect(appContext, attempt = attempt + 1)
            triggerImmediateWatchdogRecovery(appContext, delaySeconds = 2L)
            false
        }
    }

    fun reloadConfigIfActive(context: Context) {
        val appContext = context.applicationContext
        val isActiveOrStandbyTunnel = SuimonStateHolder.runtimeState.value.status == GateStatus.ACTIVE ||
            SuimonVpnService.isTunnelActive
        if (!isActiveOrStandbyTunnel) return
        if (!hasVpnPermission(appContext)) return

        val intent = Intent(appContext, SuimonVpnService::class.java).apply {
            action = SuimonVpnService.ACTION_RELOAD_CONFIG
        }
        runCatching {
            ContextCompat.startForegroundService(appContext, intent)
        }.onFailure { e ->
            Log.e(TAG, "Failed to reload VPN config", e)
        }
    }

    fun stopVpnAuthorized(context: Context, fullShutdown: Boolean = false) {
        val appContext = context.applicationContext
        SuimonStateHolder.authorizedStopInProgress = true
        cancelPendingReconnect(appContext)
        SuimonNotifications.cancelPermissionAlert(appContext)
        SuimonNotifications.cancelLockdownAlert(appContext)
        DeviceAdminHelper.tryClearAlwaysOnLockdown(appContext)

        val intent = Intent(appContext, SuimonVpnService::class.java).apply {
            action = if (fullShutdown) {
                SuimonVpnService.ACTION_STOP_FULL_DEACTIVATE
            } else {
                SuimonVpnService.ACTION_STOP_AUTHORIZED
            }
        }
        runCatching {
            appContext.startService(intent)
        }.onFailure {
            SuimonStateHolder.setStandby()
            SuimonStateHolder.authorizedStopInProgress = false
        }
    }

    fun launchRecoveryUiNow(context: Context) {
        val appContext = context.applicationContext
        SuimonNotifications.showFullScreenReconnectAlert(appContext)

        if (Settings.canDrawOverlays(appContext)) {
            val recoveryIntent = Intent(appContext, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                    Intent.FLAG_ACTIVITY_REORDER_TO_FRONT
                putExtra(MainActivity.EXTRA_AUTO_PROMPT_VPN, true)
            }
            runCatching {
                appContext.startActivity(recoveryIntent)
                Log.i(TAG, "Launched MainActivity directly via SYSTEM_ALERT_WINDOW exemption")
            }.onFailure { e ->
                Log.w(TAG, "Direct recovery activity launch failed; full-screen notification remains active", e)
            }
        }
        // Keep nudging every 6 seconds via WatchdogReceiver if user dismissed the dialog without re-granting VPN
        scheduleWatchdogRestart(appContext, delayMs = 6_000L, attempt = 1, alsoSendBroadcastNow = false)
    }

    /**
     * Enforces that Always-on VPN & Block connections without VPN remain enabled while Focus Mode
     * is active (when user has turned on strict lockdown enforcement).
     */
    fun nudgeLockdownCompliance(
        context: Context,
        missingAlwaysOn: Boolean,
        missingLockdown: Boolean,
    ) {
        val appContext = context.applicationContext
        if (SuimonStateHolder.authorizedStopInProgress) return
        if (SuimonStateHolder.isWithinSettingsGraceWindow()) return

        SuimonNotifications.showLockdownRequiredAlert(
            context = appContext,
            missingAlwaysOn = missingAlwaysOn,
            missingLockdown = missingLockdown,
        )

        Handler(Looper.getMainLooper()).post {
            runCatching {
                val localized = appContext.withAppLanguage(SuimonStateHolder.currentLanguage)
                Toast.makeText(
                    appContext,
                    localized.getString(R.string.notif_lockdown_title),
                    Toast.LENGTH_LONG,
                ).show()
            }
        }

        if (Settings.canDrawOverlays(appContext)) {
            val guardIntent = Intent(appContext, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                    Intent.FLAG_ACTIVITY_REORDER_TO_FRONT
                putExtra(MainActivity.EXTRA_ENFORCE_LOCKDOWN, true)
            }
            runCatching { appContext.startActivity(guardIntent) }
        }
    }

    fun scheduleAutoReconnect(
        context: Context,
        attempt: Int = 1,
        overrideDelayMs: Long? = null,
    ) {
        val appContext = context.applicationContext
        if (SuimonStateHolder.authorizedStopInProgress) return

        if (!hasVpnPermission(appContext)) {
            val localized = appContext.withAppLanguage(SuimonStateHolder.currentLanguage)
            SuimonStateHolder.setNeedsPermission(
                localized.getString(R.string.status_note_vpn_revoked),
            )
            launchRecoveryUiNow(appContext)
            return
        }

        // Coalesce simultaneous triggers from onRevoke + onDestroy + VpnNetworkMonitor.onLost
        val now = SystemClock.elapsedRealtime()
        val prev = lastReconnectScheduledMs.get()
        if (now - prev < RECONNECT_DEBOUNCE_MS) {
            Log.d(TAG, "Debounced duplicate reconnect trigger (${now - prev}ms since previous)")
            return
        }
        if (!lastReconnectScheduledMs.compareAndSet(prev, now)) return

        if (attempt > RECONNECT_BACKOFF_MS.size) {
            Log.w(TAG, "Reached rapid reconnect attempt limit; WorkManager watchdog will continue.")
            triggerImmediateWatchdogRecovery(appContext, delaySeconds = 15L)
            return
        }

        val delayMs = overrideDelayMs ?: RECONNECT_BACKOFF_MS[(attempt - 1).coerceIn(0, RECONNECT_BACKOFF_MS.lastIndex)]
        val localized = appContext.withAppLanguage(SuimonStateHolder.currentLanguage)
        SuimonStateHolder.setReconnecting(
            attempt = attempt,
            note = localized.getString(R.string.status_reconnecting),
        )

        val alarmManager = appContext.getSystemService(AlarmManager::class.java) ?: return
        val pendingIntent = buildReconnectPendingIntent(appContext, attempt)
        scheduleElapsedExact(alarmManager, appContext, delayMs, pendingIntent)
        Log.i(TAG, "Scheduled auto-reconnect attempt #$attempt in ${delayMs}ms")
    }

    fun scheduleWatchdogRestart(
        context: Context,
        delayMs: Long = 1_000L,
        attempt: Int = 1,
        alsoSendBroadcastNow: Boolean = false,
    ) {
        val appContext = context.applicationContext
        if (SuimonStateHolder.authorizedStopInProgress) return

        val alarmManager = appContext.getSystemService(AlarmManager::class.java)
        if (alarmManager != null) {
            val pi = buildWatchdogRestartPendingIntent(appContext, attempt)
            scheduleElapsedExact(alarmManager, appContext, delayMs, pi)
        }

        if (alsoSendBroadcastNow) {
            val broadcast = Intent(appContext, WatchdogReceiver::class.java).apply {
                action = WatchdogReceiver.ACTION_RESTART_VPN_NOW
                putExtra(WatchdogReceiver.EXTRA_ATTEMPT, attempt)
            }
            runCatching { appContext.sendBroadcast(broadcast) }
        }
    }

    fun triggerImmediateWatchdogRecovery(context: Context, delaySeconds: Long = 0L) {
        val appContext = context.applicationContext
        if (SuimonStateHolder.authorizedStopInProgress) return
        val builder = OneTimeWorkRequestBuilder<SuimonWatchdogWorker>()
        if (delaySeconds > 0L) {
            builder.setInitialDelay(delaySeconds, TimeUnit.SECONDS)
        } else {
            builder.setExpedited(OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST)
        }
        runCatching {
            WorkManager.getInstance(appContext).enqueueUniqueWork(
                RECOVERY_WORK_NAME,
                ExistingWorkPolicy.REPLACE,
                builder.build(),
            )
        }
    }

    fun cancelPendingReconnect(context: Context) {
        val appContext = context.applicationContext
        val alarmManager = appContext.getSystemService(AlarmManager::class.java)
        alarmManager?.cancel(buildReconnectPendingIntent(appContext, attempt = 0))
        alarmManager?.cancel(buildWatchdogRestartPendingIntent(appContext, attempt = 0))
        runCatching {
            WorkManager.getInstance(appContext).cancelUniqueWork(RECOVERY_WORK_NAME)
        }
    }

    private fun scheduleElapsedExact(
        alarmManager: AlarmManager,
        context: Context,
        delayMs: Long,
        pendingIntent: PendingIntent,
    ) {
        val triggerAtElapsed = SystemClock.elapsedRealtime() + delayMs
        val canExact = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            alarmManager.canScheduleExactAlarms()
        } else {
            true
        }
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

    private fun buildReconnectPendingIntent(context: Context, attempt: Int): PendingIntent {
        val intent = Intent(context, ScheduleAlarmReceiver::class.java).apply {
            action = ScheduleAlarmReceiver.ACTION_RECONNECT_VPN
            putExtra(ScheduleAlarmReceiver.EXTRA_RECONNECT_ATTEMPT, attempt)
        }
        return PendingIntent.getBroadcast(
            context,
            REQUEST_CODE_RECONNECT,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    private fun buildWatchdogRestartPendingIntent(context: Context, attempt: Int): PendingIntent {
        val intent = Intent(context, WatchdogReceiver::class.java).apply {
            action = WatchdogReceiver.ACTION_RESTART_VPN_NOW
            putExtra(WatchdogReceiver.EXTRA_ATTEMPT, attempt)
        }
        return PendingIntent.getBroadcast(
            context,
            REQUEST_CODE_WATCHDOG_RESTART,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }
}
