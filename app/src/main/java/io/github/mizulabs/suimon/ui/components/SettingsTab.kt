package io.github.mizulabs.suimon.ui.components

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AdminPanelSettings
import androidx.compose.material.icons.outlined.BatterySaver
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.VpnKey
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.mizulabs.suimon.R
import io.github.mizulabs.suimon.data.AppLanguage
import io.github.mizulabs.suimon.data.SuimonPreferences
import io.github.mizulabs.suimon.ui.SuimonUiState
import io.github.mizulabs.suimon.ui.theme.SuimonTokens

@Composable
fun SettingsTab(
    state: SuimonUiState,
    onSelectLanguage: (AppLanguage) -> Unit,
    onSaveCustomPhrase: (String) -> Unit,
    onRequestDeviceAdmin: () -> Unit,
    onOpenDeviceAdminSettings: () -> Unit,
    onRequestOverlayPermission: () -> Unit,
    onRequestBatteryExemption: () -> Unit,
    onOpenAlwaysOnVpnSettings: () -> Unit,
    onToggleLockdownEnforcement: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    val isLocked = state.isProtectionLocked

    var phraseInput by remember { mutableStateOf(state.prefs.customDeactivationPhrase) }
    var phraseSavedNotice by remember { mutableStateOf(false) }

    LaunchedEffect(state.prefs.customDeactivationPhrase) {
        phraseInput = state.prefs.customDeactivationPhrase
    }

    val trimmedLen = phraseInput.trim().length
    val phraseValid = trimmedLen >= SuimonPreferences.MIN_CUSTOM_PHRASE_LENGTH

    val borderlessFieldColors = TextFieldDefaults.colors(
        focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
        unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
        disabledContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
        errorContainerColor = MaterialTheme.colorScheme.errorContainer,
        focusedIndicatorColor = Color.Transparent,
        unfocusedIndicatorColor = Color.Transparent,
        disabledIndicatorColor = Color.Transparent,
        errorIndicatorColor = Color.Transparent,
    )

    val isAlwaysOnSatisfied = state.runtime.isAlwaysOnActive &&
        (!state.prefs.requireLockdownEnforcement || state.runtime.isLockdownActive)

    Column(
        verticalArrangement = Arrangement.spacedBy(SuimonTokens.SectionGap),
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(
                horizontal = SuimonTokens.ScreenHorizontalPadding,
                vertical = SuimonTokens.ScreenVerticalPadding,
            ),
    ) {
        // Language Selector Card
        Card(
            shape = SuimonTokens.OuterCardShape,
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.padding(SuimonTokens.CardPadding),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Outlined.Language,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = stringResource(R.string.settings_language_title),
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                }
                Text(
                    text = stringResource(R.string.settings_language_desc),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(
                    horizontalArrangement = Arrangement.spacedBy(SuimonTokens.ItemGap),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    AppLanguage.entries.forEach { lang ->
                        val selected = state.prefs.appLanguage == lang
                        Surface(
                            shape = SuimonTokens.InnerItemShape,
                            color = if (selected) {
                                MaterialTheme.colorScheme.secondaryContainer
                            } else {
                                MaterialTheme.colorScheme.surfaceContainerHigh
                            },
                            modifier = Modifier
                                .weight(1f)
                                .clip(SuimonTokens.InnerItemShape)
                                .clickable { onSelectLanguage(lang) },
                        ) {
                            Text(
                                text = lang.label,
                                style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.SemiBold),
                                color = if (selected) {
                                    MaterialTheme.colorScheme.onSecondaryContainer
                                } else {
                                    MaterialTheme.colorScheme.onSurface
                                },
                                textAlign = TextAlign.Center,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp, vertical = 12.dp),
                            )
                        }
                    }
                }
            }
        }

        // Custom Deactivation Phrase Card (min 50 chars)
        Card(
            shape = SuimonTokens.OuterCardShape,
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.padding(SuimonTokens.CardPadding),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Outlined.Lock,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = stringResource(R.string.settings_phrase_title),
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                }

                if (isLocked) {
                    LockedBanner(text = stringResource(R.string.settings_phrase_locked))
                } else {
                    Text(
                        text = stringResource(R.string.settings_phrase_desc),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }

                TextField(
                    value = phraseInput,
                    onValueChange = {
                        phraseInput = it
                        phraseSavedNotice = false
                    },
                    enabled = !isLocked,
                    minLines = 3,
                    maxLines = 5,
                    shape = SuimonTokens.InnerItemShape,
                    colors = borderlessFieldColors,
                    placeholder = { Text(stringResource(R.string.settings_phrase_hint)) },
                    isError = phraseInput.isNotBlank() && !phraseValid,
                    supportingText = {
                        val minLen = SuimonPreferences.MIN_CUSTOM_PHRASE_LENGTH
                        val msg = when {
                            phraseInput.isBlank() -> stringResource(R.string.settings_phrase_min_error, 0, minLen, minLen)
                            !phraseValid -> stringResource(
                                R.string.settings_phrase_min_error,
                                trimmedLen,
                                minLen,
                                (minLen - trimmedLen).coerceAtLeast(0),
                            )
                            else -> stringResource(R.string.settings_phrase_valid, trimmedLen)
                        }
                        Text(
                            text = msg,
                            color = when {
                                phraseInput.isNotBlank() && !phraseValid -> MaterialTheme.colorScheme.error
                                phraseValid -> MaterialTheme.colorScheme.primary
                                else -> MaterialTheme.colorScheme.onSurfaceVariant
                            },
                        )
                    },
                    modifier = Modifier.fillMaxWidth(),
                )

                Row(
                    horizontalArrangement = Arrangement.spacedBy(SuimonTokens.ItemGap),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Button(
                        onClick = {
                            onSaveCustomPhrase(phraseInput)
                            phraseSavedNotice = true
                        },
                        enabled = !isLocked && phraseValid,
                        shape = SuimonTokens.PillShape,
                        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 12.dp),
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minHeight = SuimonTokens.ActionButtonHeight),
                    ) {
                        if (phraseSavedNotice) {
                            Icon(
                                imageVector = Icons.Outlined.CheckCircle,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = stringResource(R.string.settings_phrase_saved),
                                textAlign = TextAlign.Center,
                            )
                        } else {
                            Text(
                                text = stringResource(R.string.settings_phrase_save),
                                textAlign = TextAlign.Center,
                            )
                        }
                    }

                    if (state.prefs.customDeactivationPhrase.isNotBlank() && !isLocked) {
                        FilledTonalButton(
                            onClick = {
                                phraseInput = ""
                                onSaveCustomPhrase("")
                                phraseSavedNotice = false
                            },
                            shape = SuimonTokens.PillShape,
                            contentPadding = PaddingValues(horizontal = 18.dp, vertical = 12.dp),
                            modifier = Modifier.defaultMinSize(minHeight = SuimonTokens.ActionButtonHeight),
                        ) {
                            Text(
                                text = stringResource(R.string.settings_phrase_reset),
                                textAlign = TextAlign.Center,
                            )
                        }
                    }
                }
            }
        }

        // Anti-Kill & Anti-Uninstall Protection Card (4 uniform permission rows)
        Card(
            shape = SuimonTokens.OuterCardShape,
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.padding(SuimonTokens.CardPadding),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Outlined.Security,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = stringResource(R.string.settings_anti_kill_title),
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                }
                Text(
                    text = stringResource(R.string.settings_anti_kill_desc),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                Column(
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    ProtectionPermissionRow(
                        icon = Icons.Outlined.AdminPanelSettings,
                        title = stringResource(
                            if (state.permissions.isDeviceOwner) {
                                R.string.settings_perm_device_owner_title
                            } else {
                                R.string.settings_perm_device_admin_title
                            },
                        ),
                        isGranted = state.permissions.isDeviceAdminActive,
                        onEnableClick = onRequestDeviceAdmin,
                        onRowClickWhenGranted = onOpenDeviceAdminSettings,
                    )

                    ProtectionPermissionRow(
                        icon = Icons.Outlined.Security,
                        title = stringResource(R.string.settings_perm_overlay_title),
                        isGranted = state.permissions.canDrawOverlays,
                        onEnableClick = onRequestOverlayPermission,
                    )

                    ProtectionPermissionRow(
                        icon = Icons.Outlined.BatterySaver,
                        title = stringResource(R.string.settings_perm_battery_title),
                        isGranted = state.permissions.isIgnoringBatteryOptimizations,
                        onEnableClick = onRequestBatteryExemption,
                    )

                    ProtectionPermissionRow(
                        icon = Icons.Outlined.VpnKey,
                        title = stringResource(R.string.settings_perm_always_on_vpn_title),
                        isGranted = isAlwaysOnSatisfied,
                        onEnableClick = onOpenAlwaysOnVpnSettings,
                        onRowClickWhenGranted = onOpenAlwaysOnVpnSettings,
                    )
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = stringResource(R.string.settings_mandatory_lockdown_title),
                            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Medium),
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = stringResource(R.string.settings_mandatory_lockdown_desc),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    Switch(
                        checked = state.prefs.requireLockdownEnforcement,
                        enabled = !isLocked,
                        onCheckedChange = onToggleLockdownEnforcement,
                    )
                }
            }
        }
    }
}

@Composable
private fun ProtectionPermissionRow(
    icon: ImageVector,
    title: String,
    isGranted: Boolean,
    onEnableClick: () -> Unit,
    onRowClickWhenGranted: (() -> Unit)? = null,
) {
    val rowModifier = if (isGranted && onRowClickWhenGranted != null) {
        Modifier
            .fillMaxWidth()
            .clip(SuimonTokens.InnerItemShape)
            .clickable(onClick = onRowClickWhenGranted)
    } else {
        Modifier.fillMaxWidth()
    }

    Surface(
        shape = SuimonTokens.InnerItemShape,
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        modifier = rowModifier,
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(20.dp),
            )

            Text(
                text = title,
                style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium),
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )

            if (isGranted) {
                Text(
                    text = stringResource(R.string.status_active_check),
                    style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = MaterialTheme.colorScheme.primary,
                    maxLines = 1,
                )
            } else {
                FilledTonalButton(
                    onClick = onEnableClick,
                    shape = SuimonTokens.PillShape,
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                    modifier = Modifier.height(34.dp),
                ) {
                    Text(
                        text = stringResource(R.string.btn_enable),
                        style = MaterialTheme.typography.labelLarge,
                    )
                }
            }
        }
    }
}
