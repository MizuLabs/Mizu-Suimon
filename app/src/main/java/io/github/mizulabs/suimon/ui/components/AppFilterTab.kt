package io.github.mizulabs.suimon.ui.components

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import io.github.mizulabs.suimon.R
import io.github.mizulabs.suimon.data.FirewallMode
import io.github.mizulabs.suimon.data.InstalledApp
import io.github.mizulabs.suimon.ui.SuimonUiState
import io.github.mizulabs.suimon.ui.theme.SuimonTokens

@Composable
fun AppFilterTab(
    state: SuimonUiState,
    onSwitchToPerAppMode: () -> Unit,
    onSearchQueryChange: (String) -> Unit,
    onToggleShowOnlyBlocked: () -> Unit,
    onToggleShowSystemApps: () -> Unit,
    onToggleAppBlocked: (packageName: String, blocked: Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    val isLocked = state.isProtectionLocked

    Column(
        verticalArrangement = Arrangement.spacedBy(SuimonTokens.SectionGap),
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = SuimonTokens.ScreenHorizontalPadding),
    ) {
        Spacer(modifier = Modifier.height(0.dp))

        if (isLocked) {
            LockedBanner(text = stringResource(R.string.apps_locked_banner))
        } else if (state.prefs.firewallMode != FirewallMode.PER_APP_BLOCK) {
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
                        text = stringResource(R.string.apps_mode_notice),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    FilledTonalButton(
                        onClick = onSwitchToPerAppMode,
                        shape = SuimonTokens.PillShape,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                        modifier = Modifier.height(SuimonTokens.FilterChipHeight),
                    ) {
                        Text(stringResource(R.string.btn_use_mode))
                    }
                }
            }
        }

        // Full-pill 52.dp borderless Search Bar (surfaceContainerHigh)
        Surface(
            shape = SuimonTokens.PillShape,
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            modifier = Modifier
                .fillMaxWidth()
                .height(SuimonTokens.SearchBarHeight),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(start = 16.dp, end = 6.dp),
            ) {
                Icon(
                    imageVector = Icons.Outlined.Search,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(modifier = Modifier.width(12.dp))
                Box(
                    contentAlignment = Alignment.CenterStart,
                    modifier = Modifier.weight(1f),
                ) {
                    if (state.filter.searchQuery.isEmpty()) {
                        Text(
                            text = stringResource(R.string.apps_search_placeholder),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    BasicTextField(
                        value = state.filter.searchQuery,
                        onValueChange = onSearchQueryChange,
                        singleLine = true,
                        textStyle = MaterialTheme.typography.bodyMedium.copy(
                            color = MaterialTheme.colorScheme.onSurface,
                        ),
                        cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                if (state.filter.searchQuery.isNotEmpty()) {
                    IconButton(onClick = { onSearchQueryChange("") }) {
                        Icon(
                            imageVector = Icons.Outlined.Close,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(18.dp),
                        )
                    }
                }
            }
        }

        // Full-pill 36.dp Filter Chips (no borders, secondaryContainer active fill)
        val filterChipColors = FilterChipDefaults.filterChipColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
            labelColor = MaterialTheme.colorScheme.onSurfaceVariant,
            selectedContainerColor = MaterialTheme.colorScheme.secondaryContainer,
            selectedLabelColor = MaterialTheme.colorScheme.onSecondaryContainer,
            selectedLeadingIconColor = MaterialTheme.colorScheme.onSecondaryContainer,
        )

        Row(
            horizontalArrangement = Arrangement.spacedBy(SuimonTokens.ItemGap),
            modifier = Modifier.fillMaxWidth(),
        ) {
            FilterChip(
                selected = state.filter.showOnlyBlocked,
                onClick = onToggleShowOnlyBlocked,
                shape = SuimonTokens.PillShape,
                border = null,
                colors = filterChipColors,
                label = { Text(stringResource(R.string.apps_filter_blocked, state.prefs.blockedPackages.size)) },
                modifier = Modifier.height(SuimonTokens.FilterChipHeight),
            )
            FilterChip(
                selected = state.filter.showSystemApps,
                onClick = onToggleShowSystemApps,
                shape = SuimonTokens.PillShape,
                border = null,
                colors = filterChipColors,
                label = { Text(stringResource(R.string.apps_filter_system)) },
                modifier = Modifier.height(SuimonTokens.FilterChipHeight),
            )
        }

        if (state.isLoadingApps) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier.fillMaxSize(),
            ) {
                CircularProgressIndicator(strokeWidth = 2.5.dp)
            }
        } else if (state.filteredApps.isEmpty()) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier.fillMaxSize(),
            ) {
                Text(
                    text = stringResource(R.string.apps_empty),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        } else {
            LazyColumn(
                contentPadding = PaddingValues(bottom = 20.dp),
                verticalArrangement = Arrangement.spacedBy(SuimonTokens.ItemGap),
                modifier = Modifier
                    .fillMaxSize()
                    .alpha(if (isLocked) 0.6f else 1f),
            ) {
                items(
                    items = state.filteredApps,
                    key = { it.packageName },
                ) { app ->
                    val isBlocked = app.packageName in state.prefs.blockedPackages
                    InstalledAppRow(
                        app = app,
                        isBlocked = isBlocked,
                        enabled = !isLocked,
                        onToggle = { checked -> onToggleAppBlocked(app.packageName, checked) },
                    )
                }
            }
        }
    }
}

@Composable
private fun InstalledAppRow(
    app: InstalledApp,
    isBlocked: Boolean,
    enabled: Boolean,
    onToggle: (Boolean) -> Unit,
) {
    val iconBitmap = remember(app.packageName) {
        runCatching {
            app.icon?.toBitmap(width = 96, height = 96)?.asImageBitmap()
        }.getOrNull()
    }

    Surface(
        shape = SuimonTokens.InnerItemShape,
        color = MaterialTheme.colorScheme.surfaceContainer,
        modifier = Modifier
            .fillMaxWidth()
            .clip(SuimonTokens.InnerItemShape)
            .toggleable(
                value = isBlocked,
                enabled = enabled,
                role = Role.Switch,
                onValueChange = onToggle,
            ),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = SuimonTokens.AppRowVerticalPadding),
        ) {
            if (iconBitmap != null) {
                Image(
                    bitmap = iconBitmap,
                    contentDescription = app.label,
                    modifier = Modifier
                        .size(40.dp)
                        .clip(RoundedCornerShape(10.dp)),
                )
            } else {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .size(40.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(MaterialTheme.colorScheme.surfaceContainerHigh),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Apps,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            Spacer(modifier = Modifier.width(12.dp))

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = app.label,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = app.packageName,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            Spacer(modifier = Modifier.width(8.dp))

            Switch(
                checked = isBlocked,
                enabled = enabled,
                onCheckedChange = null,
            )
        }
    }
}
