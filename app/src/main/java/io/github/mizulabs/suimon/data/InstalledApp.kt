package io.github.mizulabs.suimon.data

import android.graphics.drawable.Drawable

data class InstalledApp(
    val packageName: String,
    val label: String,
    val isSystemApp: Boolean,
    val hasLauncherEntry: Boolean,
    val icon: Drawable?,
)
