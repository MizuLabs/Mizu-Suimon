package io.github.mizulabs.suimon.data

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class InstalledAppsRepository(
    private val context: Context,
) {
    suspend fun loadInstalledApps(): List<InstalledApp> = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val selfPackage = context.packageName

        val launcherIntent = Intent(Intent.ACTION_MAIN).apply {
            addCategory(Intent.CATEGORY_LAUNCHER)
        }
        val launchablePackages = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(launcherIntent, PackageManager.ResolveInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(launcherIntent, 0)
        }.mapTo(mutableSetOf()) { it.activityInfo.packageName }

        val installedApplications = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledApplications(0)
        }

        installedApplications
            .asSequence()
            .filter { it.packageName != selfPackage }
            .distinctBy { it.packageName }
            .map { appInfo ->
                val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                    (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                val label = runCatching { pm.getApplicationLabel(appInfo).toString() }
                    .getOrDefault(appInfo.packageName)
                val icon = runCatching { pm.getApplicationIcon(appInfo) }.getOrNull()
                InstalledApp(
                    packageName = appInfo.packageName,
                    label = label.ifBlank { appInfo.packageName },
                    isSystemApp = isSystem,
                    hasLauncherEntry = appInfo.packageName in launchablePackages,
                    icon = icon,
                )
            }
            .sortedWith(
                compareByDescending<InstalledApp> { it.hasLauncherEntry }
                    .thenBy { it.label.lowercase() }
                    .thenBy { it.packageName },
            )
            .toList()
    }
}
