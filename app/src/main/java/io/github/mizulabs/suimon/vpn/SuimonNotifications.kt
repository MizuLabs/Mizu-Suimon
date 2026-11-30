package io.github.mizulabs.suimon.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import io.github.mizulabs.suimon.MainActivity
import io.github.mizulabs.suimon.R
import io.github.mizulabs.suimon.data.AppLanguage
import io.github.mizulabs.suimon.data.SuimonStateHolder
import io.github.mizulabs.suimon.ui.i18n.withAppLanguage

object SuimonNotifications {
    const val CHANNEL_VPN_ACTIVE = "suimon_vpn_active"
    const val CHANNEL_VPN_ALERT = "suimon_vpn_alert"
    const val NOTIFICATION_ID_VPN = 1001
    const val NOTIFICATION_ID_ALERT = 1002
    const val NOTIFICATION_ID_LOCKDOWN = 1003

    fun ensureChannels(
        context: Context,
        language: AppLanguage = SuimonStateHolder.currentLanguage,
    ) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        val localized = context.withAppLanguage(language)

        val activeChannel = NotificationChannel(
            CHANNEL_VPN_ACTIVE,
            localized.getString(R.string.notif_channel_active_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = localized.getString(R.string.notif_channel_active_desc)
            setShowBadge(false)
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
        }

        val alertChannel = NotificationChannel(
            CHANNEL_VPN_ALERT,
            localized.getString(R.string.notif_channel_alert_name),
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = localized.getString(R.string.notif_channel_alert_desc)
            setShowBadge(true)
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
        }

        manager.createNotificationChannel(activeChannel)
        manager.createNotificationChannel(alertChannel)
    }

    fun buildForegroundNotification(
        context: Context,
        title: String,
        body: String,
        language: AppLanguage = SuimonStateHolder.currentLanguage,
    ): Notification {
        ensureChannels(context, language)

        val openAppIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentPendingIntent = PendingIntent.getActivity(
            context,
            0,
            openAppIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        return NotificationCompat.Builder(context, CHANNEL_VPN_ACTIVE)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(body)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .setContentIntent(contentPendingIntent)
            .build()
    }

    fun showPermissionRequiredAlert(
        context: Context,
        language: AppLanguage = SuimonStateHolder.currentLanguage,
    ) {
        showRecoveryAlert(context, useFullScreenIntent = false, language = language)
    }

    fun showFullScreenReconnectAlert(
        context: Context,
        language: AppLanguage = SuimonStateHolder.currentLanguage,
    ) {
        showRecoveryAlert(context, useFullScreenIntent = true, language = language)
    }

    private fun showRecoveryAlert(
        context: Context,
        useFullScreenIntent: Boolean,
        language: AppLanguage,
    ) {
        ensureChannels(context, language)
        val localized = context.withAppLanguage(language)

        val openAppIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(MainActivity.EXTRA_AUTO_PROMPT_VPN, true)
        }
        val pendingIntent = PendingIntent.getActivity(
            context,
            if (useFullScreenIntent) 2 else 1,
            openAppIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val builder = NotificationCompat.Builder(context, CHANNEL_VPN_ALERT)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(localized.getString(R.string.notif_disconnected_title))
            .setContentText(localized.getString(R.string.notif_disconnected_body))
            .setAutoCancel(true)
            .setPriority(if (useFullScreenIntent) NotificationCompat.PRIORITY_MAX else NotificationCompat.PRIORITY_HIGH)
            .setCategory(if (useFullScreenIntent) NotificationCompat.CATEGORY_ALARM else NotificationCompat.CATEGORY_ERROR)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setContentIntent(pendingIntent)

        if (useFullScreenIntent) {
            builder.setFullScreenIntent(pendingIntent, true)
        }

        runCatching {
            NotificationManagerCompat.from(context).notify(NOTIFICATION_ID_ALERT, builder.build())
        }
    }

    fun cancelPermissionAlert(context: Context) {
        runCatching {
            NotificationManagerCompat.from(context).cancel(NOTIFICATION_ID_ALERT)
        }
    }

    fun showLockdownRequiredAlert(
        context: Context,
        missingAlwaysOn: Boolean,
        missingLockdown: Boolean,
        language: AppLanguage = SuimonStateHolder.currentLanguage,
    ) {
        ensureChannels(context, language)
        val localized = context.withAppLanguage(language)

        val openAppIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(MainActivity.EXTRA_ENFORCE_LOCKDOWN, true)
        }
        val pendingIntent = PendingIntent.getActivity(
            context,
            3,
            openAppIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val notification = NotificationCompat.Builder(context, CHANNEL_VPN_ALERT)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(localized.getString(R.string.notif_lockdown_title))
            .setContentText(localized.getString(R.string.notif_lockdown_body))
            .setOngoing(true)
            .setOnlyAlertOnce(false)
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setContentIntent(pendingIntent)
            .setFullScreenIntent(pendingIntent, true)
            .build()

        runCatching {
            NotificationManagerCompat.from(context).notify(NOTIFICATION_ID_LOCKDOWN, notification)
        }
    }

    fun cancelLockdownAlert(context: Context) {
        runCatching {
            NotificationManagerCompat.from(context).cancel(NOTIFICATION_ID_LOCKDOWN)
        }
    }
}
