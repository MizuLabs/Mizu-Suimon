package io.github.mizulabs.suimon.admin

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.util.Log
import io.github.mizulabs.suimon.R
import io.github.mizulabs.suimon.data.AppLanguage
import io.github.mizulabs.suimon.ui.i18n.withAppLanguage

object DeviceAdminHelper {
    private const val TAG = "DeviceAdminHelper"

    fun getAdminComponent(context: Context): ComponentName {
        return ComponentName(context.applicationContext, SuimonDeviceAdminReceiver::class.java)
    }

    fun isAdminActive(context: Context): Boolean {
        val dpm = context.getSystemService(DevicePolicyManager::class.java) ?: return false
        return dpm.isAdminActive(getAdminComponent(context))
    }

    fun isDeviceOwner(context: Context): Boolean {
        val dpm = context.getSystemService(DevicePolicyManager::class.java) ?: return false
        return dpm.isDeviceOwnerApp(context.packageName)
    }

    /**
     * Programmatically enforces Always-On VPN + Block connections without VPN (lockdown).
     * Android OS restricts [DevicePolicyManager.setAlwaysOnVpnPackage] strictly to Device Owner
     * / Profile Owner apps; on standard Device Admin devices this safely returns false.
     */
    fun tryEnforceAlwaysOnLockdown(context: Context): Boolean {
        val dpm = context.getSystemService(DevicePolicyManager::class.java) ?: return false
        if (!dpm.isDeviceOwnerApp(context.packageName)) return false

        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                dpm.setAlwaysOnVpnPackage(
                    getAdminComponent(context),
                    context.packageName,
                    true,
                    emptySet(),
                )
            } else {
                dpm.setAlwaysOnVpnPackage(
                    getAdminComponent(context),
                    context.packageName,
                    true,
                )
            }
            Log.i(TAG, "Device Owner enforced Always-On VPN + Lockdown successfully")
            true
        } catch (e: Exception) {
            Log.w(TAG, "Failed to enforce Always-On VPN + Lockdown", e)
            false
        }
    }

    fun tryClearAlwaysOnLockdown(context: Context): Boolean {
        val dpm = context.getSystemService(DevicePolicyManager::class.java) ?: return false
        if (!dpm.isDeviceOwnerApp(context.packageName)) return false

        return try {
            dpm.setAlwaysOnVpnPackage(getAdminComponent(context), null, false)
            Log.i(TAG, "Device Owner cleared Always-On VPN lockdown on authorized stop")
            true
        } catch (e: Exception) {
            Log.w(TAG, "Failed to clear Always-On VPN lockdown", e)
            false
        }
    }

    fun buildActivationIntent(
        context: Context,
        language: AppLanguage = AppLanguage.systemDefault(),
    ): Intent {
        val explanation = context.withAppLanguage(language).getString(R.string.device_admin_explanation)
        return Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN).apply {
            putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, getAdminComponent(context))
            putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION, explanation)
        }
    }
}
