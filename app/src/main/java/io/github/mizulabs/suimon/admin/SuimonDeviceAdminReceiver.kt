package io.github.mizulabs.suimon.admin

import android.app.admin.DeviceAdminReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import io.github.mizulabs.suimon.R
import io.github.mizulabs.suimon.data.AppLanguage
import io.github.mizulabs.suimon.data.SuimonPreferencesRepository
import io.github.mizulabs.suimon.schedule.FocusSchedulePolicy
import io.github.mizulabs.suimon.ui.i18n.withAppLanguage
import kotlinx.coroutines.runBlocking

/**
 * Device Administrator receiver that strengthens Suimon's anti-uninstall posture
 * while focus sessions are active.
 */
class SuimonDeviceAdminReceiver : DeviceAdminReceiver() {

    override fun onEnabled(context: Context, intent: Intent) {
        super.onEnabled(context, intent)
        Log.i(TAG, "Suimon Device Admin enabled")
    }

    override fun onDisableRequested(context: Context, intent: Intent): CharSequence {
        val prefs = runCatching {
            val repo = SuimonPreferencesRepository(context.applicationContext)
            runBlocking { repo.getSnapshot() }
        }.getOrNull()

        val language = prefs?.appLanguage ?: AppLanguage.systemDefault()
        val localized = context.withAppLanguage(language)
        val inFocusWindow = prefs != null &&
            FocusSchedulePolicy.shouldVpnBeActive(prefs, System.currentTimeMillis())

        return localized.getString(
            if (inFocusWindow) {
                R.string.device_admin_disable_warning_active
            } else {
                R.string.device_admin_disable_warning_standby
            },
        )
    }

    override fun onDisabled(context: Context, intent: Intent) {
        super.onDisabled(context, intent)
        Log.w(TAG, "Suimon Device Admin disabled")
    }

    companion object {
        private const val TAG = "SuimonDeviceAdmin"
    }
}
