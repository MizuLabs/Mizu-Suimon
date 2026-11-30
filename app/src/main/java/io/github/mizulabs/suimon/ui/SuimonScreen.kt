package io.github.mizulabs.suimon.ui

import android.os.Build
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.VpnKey
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import io.github.mizulabs.suimon.R
import io.github.mizulabs.suimon.data.AppLanguage
import io.github.mizulabs.suimon.data.DnsPreset
import io.github.mizulabs.suimon.data.FirewallMode
import io.github.mizulabs.suimon.data.GateStatus
import io.github.mizulabs.suimon.ui.components.AppFilterTab
import io.github.mizulabs.suimon.ui.components.DnsConfigTab
import io.github.mizulabs.suimon.ui.components.GateDashboardTab
import io.github.mizulabs.suimon.ui.components.SettingsTab
import io.github.mizulabs.suimon.ui.components.SuimonDialog
import io.github.mizulabs.suimon.ui.components.SuimonDialogPrimaryButton
import io.github.mizulabs.suimon.ui.i18n.ProvideAppLocale
import io.github.mizulabs.suimon.ui.theme.SuimonTokens

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SuimonScreen(
    state: SuimonUiState,
    onRequestVpnPermission: (activateImmediately: Boolean) -> Unit,
    onRequestNotificationPermission: () -> Unit,
    onRequestExactAlarmPermission: () -> Unit,
    onRequestBatteryExemption: () -> Unit,
    onRequestDeviceAdmin: () -> Unit,
    onOpenDeviceAdminSettings: () -> Unit,
    onRequestOverlayPermission: () -> Unit,
    onOpenAlwaysOnVpnSettings: () -> Unit,
    onSelectFirewallMode: (FirewallMode) -> Unit,
    onSelectDnsPreset: (DnsPreset) -> Unit,
    onSaveCustomDns: (primary: String, secondary: String) -> Unit,
    onAddBlockedDomains: (String) -> Unit,
    onRemoveBlockedDomain: (String) -> Unit,
    onActivateGate: () -> Unit,
    onLaunchDeactivationRitual: () -> Unit,
    onSetScheduleEnabled: (Boolean) -> Unit,
    onUpdateScheduleTimes: (startH: Int, startM: Int, endH: Int, endM: Int) -> Unit,
    onSetRequireLockdownEnforcement: (Boolean) -> Unit,
    onSaveCustomDeactivationPhrase: (String) -> Unit,
    onSelectLanguage: (AppLanguage) -> Unit,
    onSearchQueryChange: (String) -> Unit,
    onToggleShowOnlyBlocked: () -> Unit,
    onToggleShowSystemApps: () -> Unit,
    onToggleAppBlocked: (packageName: String, blocked: Boolean) -> Unit,
) {
    var selectedTab by remember { mutableIntStateOf(0) }
    val appLanguage = state.prefs.appLanguage

    ProvideAppLocale(appLanguage) {
        val navItemColors = NavigationBarItemDefaults.colors(
            selectedIconColor = MaterialTheme.colorScheme.onSecondaryContainer,
            selectedTextColor = MaterialTheme.colorScheme.onSurface,
            indicatorColor = MaterialTheme.colorScheme.secondaryContainer,
            unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
            unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        Scaffold(
            containerColor = MaterialTheme.colorScheme.surface,
            topBar = {
                CenterAlignedTopAppBar(
                    colors = TopAppBarDefaults.centerAlignedTopAppBarColors(
                        containerColor = MaterialTheme.colorScheme.surface,
                        scrolledContainerColor = MaterialTheme.colorScheme.surface,
                        titleContentColor = MaterialTheme.colorScheme.onSurface,
                    ),
                    title = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                text = "水門",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.primary,
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = stringResource(R.string.app_name),
                                style = MaterialTheme.typography.headlineSmall.copy(fontWeight = FontWeight.Medium),
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                        }
                    },
                )
            },
            bottomBar = {
                NavigationBar(
                    containerColor = MaterialTheme.colorScheme.surfaceContainer,
                ) {
                    NavigationBarItem(
                        selected = selectedTab == 0,
                        onClick = { selectedTab = 0 },
                        icon = { Icon(Icons.Outlined.Shield, contentDescription = null) },
                        label = { Text(stringResource(R.string.tab_gate)) },
                        colors = navItemColors,
                    )
                    NavigationBarItem(
                        selected = selectedTab == 1,
                        onClick = { selectedTab = 1 },
                        icon = { Icon(Icons.Outlined.Dns, contentDescription = null) },
                        label = { Text(stringResource(R.string.tab_dns)) },
                        colors = navItemColors,
                    )
                    NavigationBarItem(
                        selected = selectedTab == 2,
                        onClick = { selectedTab = 2 },
                        icon = { Icon(Icons.Outlined.Apps, contentDescription = null) },
                        label = { Text(stringResource(R.string.tab_apps, state.prefs.blockedPackages.size)) },
                        colors = navItemColors,
                    )
                    NavigationBarItem(
                        selected = selectedTab == 3,
                        onClick = { selectedTab = 3 },
                        icon = { Icon(Icons.Outlined.Settings, contentDescription = null) },
                        label = { Text(stringResource(R.string.tab_settings)) },
                        colors = navItemColors,
                    )
                }
            },
        ) { innerPadding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                when (selectedTab) {
                    0 -> GateDashboardTab(
                        state = state,
                        onRequestVpnPermission = onRequestVpnPermission,
                        onRequestNotificationPermission = onRequestNotificationPermission,
                        onRequestExactAlarmPermission = onRequestExactAlarmPermission,
                        onOpenAlwaysOnVpnSettings = onOpenAlwaysOnVpnSettings,
                        onSelectFirewallMode = onSelectFirewallMode,
                        onActivateGate = onActivateGate,
                        onLaunchDeactivationRitual = onLaunchDeactivationRitual,
                        onToggleSchedule = onSetScheduleEnabled,
                        onUpdateScheduleTimes = onUpdateScheduleTimes,
                        onNavigateToApps = { selectedTab = 2 },
                        onNavigateToDns = { selectedTab = 1 },
                    )

                    1 -> DnsConfigTab(
                        state = state,
                        onSwitchToForceDnsMode = { onSelectFirewallMode(FirewallMode.FORCE_DNS) },
                        onSelectPreset = onSelectDnsPreset,
                        onSaveCustomDns = onSaveCustomDns,
                        onAddBlockedDomains = onAddBlockedDomains,
                        onRemoveBlockedDomain = onRemoveBlockedDomain,
                    )

                    2 -> AppFilterTab(
                        state = state,
                        onSwitchToPerAppMode = { onSelectFirewallMode(FirewallMode.PER_APP_BLOCK) },
                        onSearchQueryChange = onSearchQueryChange,
                        onToggleShowOnlyBlocked = onToggleShowOnlyBlocked,
                        onToggleShowSystemApps = onToggleShowSystemApps,
                        onToggleAppBlocked = onToggleAppBlocked,
                    )

                    3 -> SettingsTab(
                        state = state,
                        onSelectLanguage = onSelectLanguage,
                        onSaveCustomPhrase = onSaveCustomDeactivationPhrase,
                        onRequestDeviceAdmin = onRequestDeviceAdmin,
                        onOpenDeviceAdminSettings = onOpenDeviceAdminSettings,
                        onRequestOverlayPermission = onRequestOverlayPermission,
                        onRequestBatteryExemption = onRequestBatteryExemption,
                        onOpenAlwaysOnVpnSettings = onOpenAlwaysOnVpnSettings,
                        onToggleLockdownEnforcement = onSetRequireLockdownEnforcement,
                    )
                }
            }
        }

        // Non-dismissable Mandatory Lockdown Enforcement Dialog (zero disconnect button)
        val mustShowLockdownGuard = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            state.runtime.status == GateStatus.ACTIVE &&
            !state.runtime.isStandbyPassThrough &&
            state.prefs.requireLockdownEnforcement &&
            (!state.runtime.isAlwaysOnActive || !state.runtime.isLockdownActive)

        if (mustShowLockdownGuard) {
            SuimonDialog(
                appLanguage = appLanguage,
                onDismissRequest = { /* Mandatory guard */ },
                properties = DialogProperties(
                    dismissOnBackPress = false,
                    dismissOnClickOutside = false,
                ),
                icon = Icons.Outlined.VpnKey,
                iconTint = MaterialTheme.colorScheme.error,
                title = stringResource(R.string.guard_title),
                body = stringResource(R.string.guard_body),
                content = {
                    Surface(
                        shape = SuimonTokens.InnerItemShape,
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.padding(14.dp),
                        ) {
                            Text(
                                text = stringResource(
                                    if (state.runtime.isAlwaysOnActive) {
                                        R.string.guard_always_on_ok
                                    } else {
                                        R.string.guard_always_on_missing
                                    },
                                ),
                                style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium),
                                color = if (state.runtime.isAlwaysOnActive) {
                                    MaterialTheme.colorScheme.primary
                                } else {
                                    MaterialTheme.colorScheme.error
                                },
                            )
                            Text(
                                text = stringResource(
                                    if (state.runtime.isLockdownActive) {
                                        R.string.guard_lockdown_ok
                                    } else {
                                        R.string.guard_lockdown_missing
                                    },
                                ),
                                style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium),
                                color = if (state.runtime.isLockdownActive) {
                                    MaterialTheme.colorScheme.primary
                                } else {
                                    MaterialTheme.colorScheme.error
                                },
                            )
                        }
                    }
                },
                actions = {
                    SuimonDialogPrimaryButton(
                        text = stringResource(R.string.guard_open_settings_btn),
                        onClick = onOpenAlwaysOnVpnSettings,
                    )
                },
            )
        }
    }
}
