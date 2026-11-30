package io.github.mizulabs.suimon.ui.components

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Surface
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
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.github.mizulabs.suimon.R
import io.github.mizulabs.suimon.data.DnsPreset
import io.github.mizulabs.suimon.data.FirewallMode
import io.github.mizulabs.suimon.data.SuimonPreferences
import io.github.mizulabs.suimon.ui.SuimonUiState
import io.github.mizulabs.suimon.ui.theme.SuimonTokens

private fun DnsPreset.descriptionRes(): Int = when (this) {
    DnsPreset.ADGUARD_FAMILY -> R.string.dns_preset_adguard_family_desc
    DnsPreset.CLOUDFLARE_FAMILY -> R.string.dns_preset_cloudflare_family_desc
    DnsPreset.CLEANBROWSING_FAMILY -> R.string.dns_preset_cleanbrowsing_family_desc
    DnsPreset.CUSTOM -> R.string.dns_preset_custom_desc
}

private val QUICK_SUGGESTED_DOMAINS = listOf(
    "tiktok.com",
    "instagram.com",
    "x.com",
    "facebook.com",
    "reddit.com",
    "youtube.com",
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DnsConfigTab(
    state: SuimonUiState,
    onSwitchToForceDnsMode: () -> Unit,
    onSelectPreset: (DnsPreset) -> Unit,
    onSaveCustomDns: (primary: String, secondary: String) -> Unit,
    onAddBlockedDomains: (String) -> Unit,
    onRemoveBlockedDomain: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val isLocked = state.isProtectionLocked

    var primaryInput by remember { mutableStateOf(state.prefs.customDnsPrimary) }
    var secondaryInput by remember { mutableStateOf(state.prefs.customDnsSecondary) }
    var domainInput by remember { mutableStateOf("") }
    var savedNotice by remember { mutableStateOf(false) }

    LaunchedEffect(state.prefs.customDnsPrimary, state.prefs.customDnsSecondary) {
        primaryInput = state.prefs.customDnsPrimary
        secondaryInput = state.prefs.customDnsSecondary
    }

    val primaryValid = SuimonPreferences.isValidIpv4(primaryInput)
    val secondaryValid = secondaryInput.isBlank() || SuimonPreferences.isValidIpv4(secondaryInput)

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
        if (isLocked) {
            LockedBanner(text = stringResource(R.string.dns_locked_banner))
        } else if (state.prefs.firewallMode != FirewallMode.FORCE_DNS) {
            Surface(
                shape = SuimonTokens.InnerItemShape,
                color = MaterialTheme.colorScheme.surfaceContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = SuimonTokens.CardPadding, vertical = 12.dp),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Dns,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                    )
                    Spacer(modifier = Modifier.width(12.dp))
                    Text(
                        text = stringResource(R.string.dns_mode_notice),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    FilledTonalButton(
                        onClick = onSwitchToForceDnsMode,
                        shape = SuimonTokens.PillShape,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                        modifier = Modifier.height(SuimonTokens.FilterChipHeight),
                    ) {
                        Text(stringResource(R.string.btn_use_mode))
                    }
                }
            }
        }

        // Upstream Family DNS Preset Card
        Card(
            shape = SuimonTokens.OuterCardShape,
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
            modifier = Modifier
                .fillMaxWidth()
                .alpha(if (isLocked) 0.6f else 1f),
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(SuimonTokens.ItemGap),
                modifier = Modifier.padding(SuimonTokens.CardPadding),
            ) {
                Text(
                    text = stringResource(R.string.dns_upstream_title),
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    text = stringResource(R.string.dns_upstream_desc),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                Spacer(modifier = Modifier.height(4.dp))

                DnsPreset.entries.forEach { preset ->
                    val selected = state.prefs.dnsPreset == preset
                    val presetDesc = stringResource(preset.descriptionRes())
                    Surface(
                        shape = SuimonTokens.InnerItemShape,
                        color = if (selected) {
                            MaterialTheme.colorScheme.secondaryContainer
                        } else {
                            MaterialTheme.colorScheme.surfaceContainerHigh
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(SuimonTokens.InnerItemShape)
                            .clickable(enabled = !isLocked) {
                                savedNotice = false
                                onSelectPreset(preset)
                            },
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                        ) {
                            RadioButton(
                                selected = selected,
                                enabled = !isLocked,
                                colors = RadioButtonDefaults.colors(
                                    selectedColor = MaterialTheme.colorScheme.onSecondaryContainer,
                                    unselectedColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                ),
                                onClick = {
                                    savedNotice = false
                                    onSelectPreset(preset)
                                },
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = preset.displayName,
                                    style = MaterialTheme.typography.titleMedium,
                                    color = if (selected) {
                                        MaterialTheme.colorScheme.onSecondaryContainer
                                    } else {
                                        MaterialTheme.colorScheme.onSurface
                                    },
                                )
                                Text(
                                    text = if (preset.primaryIp.isNotEmpty()) {
                                        "${preset.primaryIp} • $presetDesc"
                                    } else {
                                        presetDesc
                                    },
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

                if (state.prefs.dnsPreset == DnsPreset.CUSTOM) {
                    Spacer(modifier = Modifier.height(4.dp))
                    TextField(
                        value = primaryInput,
                        onValueChange = {
                            primaryInput = it
                            savedNotice = false
                        },
                        enabled = !isLocked,
                        singleLine = true,
                        shape = SuimonTokens.InnerItemShape,
                        colors = borderlessFieldColors,
                        label = { Text(stringResource(R.string.dns_primary_label)) },
                        placeholder = { Text("94.140.14.15") },
                        isError = primaryInput.isNotBlank() && !primaryValid,
                        supportingText = {
                            if (primaryInput.isNotBlank() && !primaryValid) {
                                Text(stringResource(R.string.dns_invalid_ipv4))
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    TextField(
                        value = secondaryInput,
                        onValueChange = {
                            secondaryInput = it
                            savedNotice = false
                        },
                        enabled = !isLocked,
                        singleLine = true,
                        shape = SuimonTokens.InnerItemShape,
                        colors = borderlessFieldColors,
                        label = { Text(stringResource(R.string.dns_secondary_label)) },
                        placeholder = { Text("94.140.15.16") },
                        isError = secondaryInput.isNotBlank() && !secondaryValid,
                        supportingText = {
                            if (secondaryInput.isNotBlank() && !secondaryValid) {
                                Text(stringResource(R.string.dns_invalid_ipv4))
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Button(
                        onClick = {
                            onSaveCustomDns(primaryInput, secondaryInput)
                            savedNotice = true
                        },
                        enabled = !isLocked && primaryValid && secondaryValid,
                        shape = SuimonTokens.PillShape,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(SuimonTokens.ActionButtonHeight),
                    ) {
                        if (savedNotice) {
                            Icon(
                                imageVector = Icons.Outlined.CheckCircle,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(stringResource(R.string.dns_saved))
                        } else {
                            Text(stringResource(R.string.dns_save_btn))
                        }
                    }
                }
            }
        }

        // Custom Domain Blocklist Card
        Card(
            shape = SuimonTokens.OuterCardShape,
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
            modifier = Modifier
                .fillMaxWidth()
                .alpha(if (isLocked) 0.6f else 1f),
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.padding(SuimonTokens.CardPadding),
            ) {
                Text(
                    text = stringResource(R.string.dns_blocklist_title, state.prefs.blockedDomains.size),
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    text = stringResource(R.string.dns_blocklist_desc),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    TextField(
                        value = domainInput,
                        onValueChange = { domainInput = it },
                        enabled = !isLocked,
                        singleLine = true,
                        shape = SuimonTokens.PillShape,
                        colors = borderlessFieldColors,
                        placeholder = { Text(stringResource(R.string.dns_domain_placeholder)) },
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(modifier = Modifier.width(SuimonTokens.ItemGap))
                    Button(
                        onClick = {
                            onAddBlockedDomains(domainInput)
                            domainInput = ""
                        },
                        enabled = !isLocked && domainInput.isNotBlank(),
                        shape = SuimonTokens.PillShape,
                        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 0.dp),
                        modifier = Modifier.height(SuimonTokens.ActionButtonHeight),
                    ) {
                        Icon(imageVector = Icons.Outlined.Add, contentDescription = null)
                    }
                }

                val remainingSuggestions = QUICK_SUGGESTED_DOMAINS.filter { it !in state.prefs.blockedDomains }
                if (remainingSuggestions.isNotEmpty() && !isLocked) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(SuimonTokens.ItemGap),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        remainingSuggestions.forEach { suggestion ->
                            AssistChip(
                                onClick = { onAddBlockedDomains(suggestion) },
                                shape = SuimonTokens.PillShape,
                                border = null,
                                colors = AssistChipDefaults.assistChipColors(
                                    containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                                    labelColor = MaterialTheme.colorScheme.onSurface,
                                ),
                                label = { Text("+ $suggestion") },
                                modifier = Modifier.height(SuimonTokens.FilterChipHeight),
                            )
                        }
                    }
                }

                if (state.prefs.blockedDomains.isEmpty()) {
                    Text(
                        text = stringResource(R.string.dns_blocklist_empty, state.prefs.dnsPreset.displayName),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(SuimonTokens.ItemGap)) {
                        state.prefs.blockedDomains.sorted().forEach { domain ->
                            Surface(
                                shape = SuimonTokens.InnerItemShape,
                                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    modifier = Modifier.padding(start = 14.dp, end = 4.dp, top = 4.dp, bottom = 4.dp),
                                ) {
                                    Text(
                                        text = domain,
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onSurface,
                                        modifier = Modifier.weight(1f),
                                    )
                                    IconButton(
                                        onClick = { onRemoveBlockedDomain(domain) },
                                        enabled = !isLocked,
                                    ) {
                                        Icon(
                                            imageVector = if (isLocked) Icons.Outlined.Lock else Icons.Outlined.Close,
                                            contentDescription = null,
                                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                            modifier = Modifier.size(18.dp),
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Private DNS Tip Card
        Surface(
            shape = SuimonTokens.InnerItemShape,
            color = MaterialTheme.colorScheme.surfaceContainer,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Row(
                verticalAlignment = Alignment.Top,
                modifier = Modifier.padding(SuimonTokens.CardPadding),
            ) {
                Icon(
                    imageVector = Icons.Outlined.Info,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(modifier = Modifier.width(10.dp))
                Text(
                    text = stringResource(R.string.dns_private_dns_tip),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}
