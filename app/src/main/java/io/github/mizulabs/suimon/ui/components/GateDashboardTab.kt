package io.github.mizulabs.suimon.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Alarm
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.NotificationsActive
import androidx.compose.material.icons.outlined.Schedule
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Sync
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material.icons.outlined.VpnKey
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TimePicker
import androidx.compose.material3.rememberTimePickerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.mizulabs.suimon.R
import io.github.mizulabs.suimon.data.FirewallMode
import io.github.mizulabs.suimon.data.GateStatus
import io.github.mizulabs.suimon.schedule.FocusSchedulePolicy
import io.github.mizulabs.suimon.ui.SuimonUiState
import io.github.mizulabs.suimon.ui.theme.SuimonTokens

private fun FirewallMode.titleRes(): Int = when (this) {
    FirewallMode.PER_APP_BLOCK -> R.string.mode_per_app_title
    FirewallMode.FORCE_DNS -> R.string.mode_force_dns_title
}

private fun FirewallMode.descRes(): Int = when (this) {
    FirewallMode.PER_APP_BLOCK -> R.string.mode_per_app_desc
    FirewallMode.FORCE_DNS -> R.string.mode_force_dns_desc
}

private enum class EditingTimeField {
    START,
    END,
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GateDashboardTab(
    state: SuimonUiState,
    onRequestVpnPermission: (activateImmediately: Boolean) -> Unit,
    onRequestNotificationPermission: () -> Unit,
    onRequestExactAlarmPermission: () -> Unit,
    onOpenAlwaysOnVpnSettings: () -> Unit,
    onSelectFirewallMode: (FirewallMode) -> Unit,
    onActivateGate: () -> Unit,
    onLaunchDeactivationRitual: () -> Unit,
    onToggleSchedule: (Boolean) -> Unit,
    onUpdateScheduleTimes: (startH: Int, startM: Int, endH: Int, endM: Int) -> Unit,
    onNavigateToApps: () -> Unit,
    onNavigateToDns: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val isActive = state.runtime.status == GateStatus.ACTIVE
    val isLocked = state.isProtectionLocked
    val isReconnecting = state.runtime.status == GateStatus.RECONNECTING
    val needsPermission = state.runtime.status == GateStatus.NEEDS_PERMISSION || !state.permissions.hasVpnPermission

    var editingTimeField by remember { mutableStateOf<EditingTimeField?>(null) }

    val badgeContainerColor by animateColorAsState(
        targetValue = when {
            isActive -> MaterialTheme.colorScheme.secondaryContainer
            isReconnecting || needsPermission -> MaterialTheme.colorScheme.errorContainer
            else -> MaterialTheme.colorScheme.surfaceContainerHigh
        },
        label = "badgeContainer",
    )
    val badgeContentColor by animateColorAsState(
        targetValue = when {
            isActive -> MaterialTheme.colorScheme.onSecondaryContainer
            isReconnecting || needsPermission -> MaterialTheme.colorScheme.onErrorContainer
            else -> MaterialTheme.colorScheme.onSurfaceVariant
        },
        label = "badgeContent",
    )

    val scheduleWindowText =
        "${FocusSchedulePolicy.formatTime(state.prefs.startHour, state.prefs.startMinute)}–${FocusSchedulePolicy.formatTime(state.prefs.endHour, state.prefs.endMinute)}"

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(
                horizontal = SuimonTokens.ScreenHorizontalPadding,
                vertical = SuimonTokens.ScreenVerticalPadding,
            ),
        verticalArrangement = Arrangement.spacedBy(SuimonTokens.SectionGap),
    ) {
        // Hero Gate Card
        Card(
            shape = SuimonTokens.OuterCardShape,
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = SuimonTokens.CardPadding, vertical = 20.dp),
            ) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .size(72.dp)
                        .clip(CircleShape)
                        .background(badgeContainerColor),
                ) {
                    Icon(
                        imageVector = when {
                            isActive -> Icons.Outlined.VerifiedUser
                            isReconnecting -> Icons.Outlined.Sync
                            state.prefs.firewallMode == FirewallMode.FORCE_DNS -> Icons.Outlined.Dns
                            else -> Icons.Outlined.Shield
                        },
                        contentDescription = null,
                        tint = badgeContentColor,
                        modifier = Modifier.size(34.dp),
                    )
                }

                Spacer(modifier = Modifier.height(12.dp))

                Surface(
                    shape = SuimonTokens.PillShape,
                    color = badgeContainerColor,
                ) {
                    val activeModeTitle = stringResource(state.prefs.firewallMode.titleRes()).uppercase()
                    Text(
                        text = when {
                            isActive -> "${stringResource(R.string.status_active_prefix)} • $activeModeTitle"
                            isReconnecting -> stringResource(R.string.status_reconnecting)
                            needsPermission -> stringResource(R.string.status_needs_permission)
                            else -> stringResource(R.string.status_standby)
                        },
                        style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                        color = badgeContentColor,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp),
                    )
                }

                Spacer(modifier = Modifier.height(12.dp))

                Text(
                    text = if (state.prefs.scheduleEnabled) state.countdownFormatted else "— — : — —",
                    style = MaterialTheme.typography.displaySmall,
                    color = MaterialTheme.colorScheme.onSurface,
                )

                Spacer(modifier = Modifier.height(4.dp))

                Text(
                    text = state.runtime.statusNote ?: state.countdownTitle,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                )

                Spacer(modifier = Modifier.height(16.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
                Spacer(modifier = Modifier.height(12.dp))

                // Full-width top metric row to eliminate IP vs Schedule collision
                if (state.prefs.firewallMode == FirewallMode.FORCE_DNS) {
                    Surface(
                        shape = SuimonTokens.InnerItemShape,
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.Center,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.Dns,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(16.dp),
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = "${state.prefs.effectivePrimaryDns} • ${state.prefs.dnsPreset.displayName}",
                                style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(SuimonTokens.ItemGap))

                    Row(
                        horizontalArrangement = Arrangement.spacedBy(SuimonTokens.ItemGap),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        MetricTile(
                            value = scheduleWindowText,
                            label = stringResource(R.string.metric_focus_schedule),
                            modifier = Modifier.weight(1f),
                        )
                        MetricTile(
                            value = "${state.prefs.blockedDomains.size}",
                            label = stringResource(R.string.metric_blocked_domains),
                            modifier = Modifier.weight(1f),
                        )
                    }
                } else {
                    Surface(
                        shape = SuimonTokens.InnerItemShape,
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.Center,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                        ) {
                            Text(
                                text = "${stringResource(R.string.metric_auto_reconnect)} • ${
                                    stringResource(
                                        if (isActive || state.prefs.scheduleEnabled) R.string.status_on else R.string.status_ready,
                                    )
                                }",
                                style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(SuimonTokens.ItemGap))

                    Row(
                        horizontalArrangement = Arrangement.spacedBy(SuimonTokens.ItemGap),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        MetricTile(
                            value = scheduleWindowText,
                            label = stringResource(R.string.metric_focus_schedule),
                            modifier = Modifier.weight(1f),
                        )
                        MetricTile(
                            value = "${state.prefs.blockedPackages.size}",
                            label = stringResource(R.string.metric_blocked_apps),
                            modifier = Modifier.weight(1f),
                        )
                    }
                }

                // Single-line Anti-Bypass telemetry pill
                if (isActive) {
                    val m = state.runtime.metrics
                    Spacer(modifier = Modifier.height(10.dp))
                    Surface(
                        shape = SuimonTokens.PillShape,
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = "Anti-Bypass: QUIC ${m.blockedQuicCount} • DoH/DoT ${m.blockedDohDotCount} • SNI ${m.blockedSniCount} • DNS ${m.blockedDnsCount}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 10.dp, vertical = 7.dp),
                        )
                    }
                }
            }
        }

        // Firewall Mode Selector Card (locked while active)
        Card(
            shape = SuimonTokens.OuterCardShape,
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
            modifier = Modifier
                .fillMaxWidth()
                .alpha(if (isLocked) 0.65f else 1f),
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.padding(SuimonTokens.CardPadding),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = stringResource(R.string.gate_mode_title),
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                    )
                    if (isLocked) {
                        Icon(
                            imageVector = Icons.Outlined.Lock,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(16.dp),
                        )
                    }
                }
                Row(
                    horizontalArrangement = Arrangement.spacedBy(SuimonTokens.ItemGap),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(IntrinsicSize.Max),
                ) {
                    FirewallMode.entries.forEach { mode ->
                        val selected = state.prefs.firewallMode == mode
                        Surface(
                            shape = SuimonTokens.InnerItemShape,
                            color = if (selected) {
                                MaterialTheme.colorScheme.secondaryContainer
                            } else {
                                MaterialTheme.colorScheme.surfaceContainerHigh
                            },
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxHeight()
                                .clip(SuimonTokens.InnerItemShape)
                                .clickable(enabled = !isLocked) { onSelectFirewallMode(mode) },
                        ) {
                            Column(modifier = Modifier.padding(12.dp)) {
                                Text(
                                    text = stringResource(mode.titleRes()),
                                    style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.SemiBold),
                                    color = if (selected) {
                                        MaterialTheme.colorScheme.onSecondaryContainer
                                    } else {
                                        MaterialTheme.colorScheme.onSurface
                                    },
                                )
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    text = stringResource(mode.descRes()),
                                    style = MaterialTheme.typography.labelMedium,
                                    color = if (selected) {
                                        MaterialTheme.colorScheme.onSecondaryContainer.copy(alpha = 0.85f)
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    },
                                )
                            }
                        }
                    }
                }
            }
        }

        // Permission / Warning Banners (errorContainer / onErrorContainer, no borders)
        if (!state.permissions.hasVpnPermission) {
            WarningBannerCard(
                icon = Icons.Outlined.VpnKey,
                title = stringResource(R.string.perm_vpn_title),
                description = stringResource(R.string.perm_vpn_desc),
                actionLabel = stringResource(R.string.perm_vpn_action),
                onAction = { onRequestVpnPermission(false) },
            )
        }

        if (!state.permissions.hasNotificationPermission) {
            WarningBannerCard(
                icon = Icons.Outlined.NotificationsActive,
                title = stringResource(R.string.perm_notif_title),
                description = stringResource(R.string.perm_notif_desc),
                actionLabel = stringResource(R.string.perm_notif_action),
                onAction = onRequestNotificationPermission,
            )
        }

        if (!state.permissions.canScheduleExactAlarms) {
            WarningBannerCard(
                icon = Icons.Outlined.Alarm,
                title = stringResource(R.string.perm_alarm_title),
                description = stringResource(R.string.perm_alarm_desc),
                actionLabel = stringResource(R.string.perm_alarm_action),
                onAction = onRequestExactAlarmPermission,
            )
        }

        if (isActive && (!state.runtime.isAlwaysOnActive || !state.runtime.isLockdownActive)) {
            val missingText = buildString {
                if (!state.runtime.isAlwaysOnActive) append("Always-on VPN")
                if (!state.runtime.isAlwaysOnActive && !state.runtime.isLockdownActive) append(" & ")
                if (!state.runtime.isLockdownActive) append("Block connections without VPN")
            }
            WarningBannerCard(
                icon = Icons.Outlined.VpnKey,
                title = stringResource(R.string.perm_complete_lockdown_title, missingText),
                description = stringResource(R.string.perm_complete_lockdown_desc),
                actionLabel = stringResource(R.string.perm_complete_lockdown_action),
                onAction = onOpenAlwaysOnVpnSettings,
            )
        }

        // Primary Action Button (Pill, 48.dp)
        if (isActive || isReconnecting) {
            Button(
                onClick = onLaunchDeactivationRitual,
                shape = SuimonTokens.PillShape,
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.errorContainer,
                    contentColor = MaterialTheme.colorScheme.onErrorContainer,
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(SuimonTokens.ActionButtonHeight),
            ) {
                Icon(
                    imageVector = Icons.Outlined.Lock,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = stringResource(R.string.btn_stop_focus_strict),
                    style = MaterialTheme.typography.titleMedium,
                )
            }
        } else {
            Button(
                onClick = {
                    if (state.permissions.hasVpnPermission) {
                        onActivateGate()
                    } else {
                        onRequestVpnPermission(true)
                    }
                },
                shape = SuimonTokens.PillShape,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(SuimonTokens.ActionButtonHeight),
            ) {
                Icon(
                    imageVector = Icons.Outlined.Shield,
                    contentDescription = null,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = stringResource(
                        if (state.permissions.hasVpnPermission) R.string.btn_activate_now else R.string.btn_grant_and_activate,
                    ),
                    style = MaterialTheme.typography.titleMedium,
                )
            }
        }

        // Custom Automatic Schedule Card
        Card(
            shape = SuimonTokens.OuterCardShape,
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
            modifier = Modifier
                .fillMaxWidth()
                .alpha(if (isLocked) 0.65f else 1f),
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier.padding(SuimonTokens.CardPadding),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = stringResource(R.string.schedule_card_title),
                            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = stringResource(R.string.schedule_card_desc),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Spacer(modifier = Modifier.width(12.dp))
                    Switch(
                        checked = state.prefs.scheduleEnabled,
                        enabled = !isLocked,
                        onCheckedChange = onToggleSchedule,
                    )
                }

                Row(
                    horizontalArrangement = Arrangement.spacedBy(SuimonTokens.ItemGap),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    TimeChipBox(
                        label = stringResource(R.string.schedule_start_label),
                        timeText = FocusSchedulePolicy.formatTime(state.prefs.startHour, state.prefs.startMinute),
                        enabled = !isLocked && state.prefs.scheduleEnabled,
                        onClick = { editingTimeField = EditingTimeField.START },
                        modifier = Modifier.weight(1f),
                    )
                    TimeChipBox(
                        label = stringResource(R.string.schedule_end_label),
                        timeText = FocusSchedulePolicy.formatTime(state.prefs.endHour, state.prefs.endMinute),
                        enabled = !isLocked && state.prefs.scheduleEnabled,
                        onClick = { editingTimeField = EditingTimeField.END },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }

        // Quick shortcut banner
        if (state.prefs.firewallMode == FirewallMode.PER_APP_BLOCK && state.prefs.blockedPackages.isEmpty()) {
            Surface(
                shape = SuimonTokens.InnerItemShape,
                color = MaterialTheme.colorScheme.surfaceContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = SuimonTokens.CardPadding, vertical = 12.dp),
                ) {
                    Text(
                        text = stringResource(R.string.no_blocked_apps_hint),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    FilledTonalButton(
                        onClick = onNavigateToApps,
                        shape = SuimonTokens.PillShape,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                        modifier = Modifier.height(SuimonTokens.FilterChipHeight),
                    ) {
                        Text(stringResource(R.string.btn_choose))
                    }
                }
            }
        } else if (state.prefs.firewallMode == FirewallMode.FORCE_DNS) {
            Surface(
                shape = SuimonTokens.InnerItemShape,
                color = MaterialTheme.colorScheme.surfaceContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = SuimonTokens.CardPadding, vertical = 12.dp),
                ) {
                    Text(
                        text = stringResource(
                            R.string.active_upstream_hint,
                            state.prefs.dnsPreset.displayName,
                            state.prefs.effectivePrimaryDns,
                        ),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    FilledTonalButton(
                        onClick = onNavigateToDns,
                        shape = SuimonTokens.PillShape,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                        modifier = Modifier.height(SuimonTokens.FilterChipHeight),
                    ) {
                        Text(stringResource(R.string.btn_configure_dns))
                    }
                }
            }
        }
    }

    // Material 3 TimePicker dialog for custom start/end hours
    val activeField = editingTimeField
    if (activeField != null) {
        val initialHour = if (activeField == EditingTimeField.START) state.prefs.startHour else state.prefs.endHour
        val initialMinute = if (activeField == EditingTimeField.START) state.prefs.startMinute else state.prefs.endMinute
        val pickerState = rememberTimePickerState(
            initialHour = initialHour,
            initialMinute = initialMinute,
            is24Hour = true,
        )
        val appLanguage = state.prefs.appLanguage

        SuimonDialog(
            appLanguage = appLanguage,
            onDismissRequest = { editingTimeField = null },
            icon = Icons.Outlined.Schedule,
            iconTint = MaterialTheme.colorScheme.primary,
            title = stringResource(
                if (activeField == EditingTimeField.START) {
                    R.string.schedule_pick_start_title
                } else {
                    R.string.schedule_pick_end_title
                },
            ),
            content = {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    TimePicker(state = pickerState)
                }
            },
            actions = {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    SuimonDialogTonalButton(
                        text = stringResource(R.string.btn_cancel),
                        onClick = { editingTimeField = null },
                        modifier = Modifier.weight(1f),
                    )
                    SuimonDialogPrimaryButton(
                        text = stringResource(R.string.btn_save),
                        onClick = {
                            if (activeField == EditingTimeField.START) {
                                onUpdateScheduleTimes(pickerState.hour, pickerState.minute, state.prefs.endHour, state.prefs.endMinute)
                            } else {
                                onUpdateScheduleTimes(state.prefs.startHour, state.prefs.startMinute, pickerState.hour, pickerState.minute)
                            }
                            editingTimeField = null
                        },
                        modifier = Modifier.weight(1f),
                    )
                }
            },
        )
    }
}

@Composable
private fun MetricTile(
    value: String,
    label: String,
    modifier: Modifier = Modifier,
) {
    Surface(
        shape = SuimonTokens.InnerItemShape,
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        modifier = modifier,
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 10.dp, vertical = 10.dp),
        ) {
            Text(
                text = value,
                style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun TimeChipBox(
    label: String,
    timeText: String,
    enabled: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Surface(
        shape = SuimonTokens.InnerItemShape,
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        modifier = modifier
            .clip(SuimonTokens.InnerItemShape)
            .clickable(enabled = enabled, onClick = onClick),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 12.dp),
        ) {
            Icon(
                imageVector = Icons.Outlined.Schedule,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(18.dp),
            )
            Spacer(modifier = Modifier.width(8.dp))
            Column {
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = timeText,
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
        }
    }
}

@Composable
private fun WarningBannerCard(
    icon: ImageVector,
    title: String,
    description: String,
    actionLabel: String,
    onAction: () -> Unit,
) {
    Surface(
        shape = SuimonTokens.InnerItemShape,
        color = MaterialTheme.colorScheme.errorContainer,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxWidth()
                .padding(SuimonTokens.CardPadding),
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onErrorContainer,
                modifier = Modifier.size(22.dp),
            )
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = MaterialTheme.colorScheme.onErrorContainer,
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = description,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onErrorContainer.copy(alpha = 0.85f),
                )
            }
            Spacer(modifier = Modifier.width(8.dp))
            Button(
                onClick = onAction,
                shape = SuimonTokens.PillShape,
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.error,
                    contentColor = MaterialTheme.colorScheme.onError,
                ),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                modifier = Modifier.height(SuimonTokens.FilterChipHeight),
            ) {
                Text(actionLabel)
            }
        }
    }
}
