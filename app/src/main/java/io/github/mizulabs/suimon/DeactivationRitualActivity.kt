package io.github.mizulabs.suimon

import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.waitForUpOrCancellation
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.TouchApp
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.lifecycleScope
import io.github.mizulabs.suimon.admin.DeviceAdminHelper
import io.github.mizulabs.suimon.data.AppLanguage
import io.github.mizulabs.suimon.data.SuimonPreferences
import io.github.mizulabs.suimon.data.SuimonPreferencesRepository
import io.github.mizulabs.suimon.data.SuimonStateHolder
import io.github.mizulabs.suimon.schedule.FocusSchedulePolicy
import io.github.mizulabs.suimon.schedule.FocusScheduler
import io.github.mizulabs.suimon.ui.components.SuimonDialog
import io.github.mizulabs.suimon.ui.components.SuimonDialogDestructiveButton
import io.github.mizulabs.suimon.ui.components.SuimonDialogPrimaryButton
import io.github.mizulabs.suimon.ui.components.SuimonDialogTextButton
import io.github.mizulabs.suimon.ui.i18n.ProvideAppLocale
import io.github.mizulabs.suimon.ui.i18n.withAppLanguage
import io.github.mizulabs.suimon.ui.theme.SuimonTheme
import io.github.mizulabs.suimon.ui.theme.SuimonTokens
import io.github.mizulabs.suimon.vpn.VpnController
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.Locale

private enum class RitualDialogStage {
    NONE,
    STEP2_PHRASE_TYPING,
    STEP3_STATIONARY_HOLD,
    STEP4_FINAL_AWARENESS,
}

class DeactivationRitualActivity : ComponentActivity() {

    private lateinit var repository: SuimonPreferencesRepository

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        repository = SuimonPreferencesRepository(applicationContext)

        setContent {
            val prefs by repository.preferencesFlow.collectAsState(initial = SuimonPreferences())

            SuimonTheme {
                ProvideAppLocale(prefs.appLanguage) {
                    val customPhrase = prefs.customDeactivationPhrase.trim()
                    val targetPhrase = if (customPhrase.length >= SuimonPreferences.MIN_CUSTOM_PHRASE_LENGTH) {
                        customPhrase
                    } else {
                        stringResource(R.string.default_deactivation_phrase)
                    }

                    DeactivationRitualScreen(
                        appLanguage = prefs.appLanguage,
                        targetPhrase = targetPhrase,
                        onCancelBackToFocus = { finish() },
                        onCompleteDeactivation = { completeAuthorizedShutdown() },
                    )
                }
            }
        }
    }

    private fun completeAuthorizedShutdown() {
        lifecycleScope.launch {
            val now = System.currentTimeMillis()
            val prefs = repository.getSnapshot()
            val inWindow = FocusSchedulePolicy.isWithinFocusWindow(now, prefs)
            val windowEnd = FocusSchedulePolicy.currentWindowEndMillis(now, prefs)

            val runtime = SuimonStateHolder.runtimeState.value
            val wasSystemAlwaysOn = runtime.isAlwaysOnActive || runtime.isLockdownActive
            val isDeviceOwner = DeviceAdminHelper.isDeviceOwner(applicationContext)

            repository.recordAuthorizedStop(
                isWithinScheduleWindow = inWindow,
                currentWindowEndMillis = windowEnd,
            )
            val updatedPrefs = repository.getSnapshot()
            FocusScheduler.rescheduleAll(applicationContext, updatedPrefs, now)

            // Full shutdown: disconnects VPN completely and clears Device Owner Always-On + Lockdown
            VpnController.stopVpnAuthorized(applicationContext, fullShutdown = true)

            if (wasSystemAlwaysOn && !isDeviceOwner) {
                val toastMessage = applicationContext
                    .withAppLanguage(prefs.appLanguage)
                    .getString(R.string.ritual_always_on_turn_off_toast)
                Toast.makeText(applicationContext, toastMessage, Toast.LENGTH_LONG).show()
                runCatching {
                    startActivity(
                        Intent(Settings.ACTION_VPN_SETTINGS).apply {
                            flags = Intent.FLAG_ACTIVITY_NEW_TASK
                        },
                    )
                }
            }

            setResult(RESULT_OK)
            finish()
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DeactivationRitualScreen(
    appLanguage: AppLanguage,
    targetPhrase: String,
    onCancelBackToFocus: () -> Unit,
    onCompleteDeactivation: () -> Unit,
) {
    var hasReadChecked by remember { mutableStateOf(false) }
    var stage1Countdown by remember { mutableIntStateOf(10) }
    var dialogStage by remember { mutableStateOf(RitualDialogStage.NONE) }
    var confirmedUserPhrase by remember { mutableStateOf("") }

    // 10-second reflection timer runs only after the user checks the confirmation box
    LaunchedEffect(hasReadChecked) {
        if (!hasReadChecked) {
            stage1Countdown = 10
        } else {
            stage1Countdown = 10
            while (stage1Countdown > 0) {
                delay(1_000L)
                stage1Countdown--
            }
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.surface,
        topBar = {
            CenterAlignedTopAppBar(
                colors = TopAppBarDefaults.centerAlignedTopAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    scrolledContainerColor = MaterialTheme.colorScheme.surface,
                ),
                navigationIcon = {
                    IconButton(onClick = onCancelBackToFocus) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = null)
                    }
                },
                title = {
                    Text(
                        text = stringResource(R.string.ritual_title),
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                    )
                },
            )
        },
    ) { innerPadding ->
        Column(
            verticalArrangement = Arrangement.spacedBy(SuimonTokens.SectionGap),
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(
                    horizontal = SuimonTokens.ScreenHorizontalPadding,
                    vertical = SuimonTokens.ScreenVerticalPadding,
                ),
        ) {
            Surface(
                shape = SuimonTokens.PillShape,
                color = MaterialTheme.colorScheme.errorContainer,
            ) {
                Text(
                    text = stringResource(R.string.ritual_step1_badge),
                    style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = MaterialTheme.colorScheme.onErrorContainer,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp),
                )
            }

            Card(
                shape = SuimonTokens.OuterCardShape,
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                    modifier = Modifier.padding(SuimonTokens.CardPadding),
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Outlined.WarningAmber,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.error,
                            modifier = Modifier.size(24.dp),
                        )
                        Spacer(modifier = Modifier.width(10.dp))
                        Text(
                            text = stringResource(R.string.ritual_warning_heading),
                            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                    }

                    Text(
                        text = stringResource(R.string.ritual_warning_essay),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            Surface(
                shape = SuimonTokens.InnerItemShape,
                color = if (hasReadChecked) {
                    MaterialTheme.colorScheme.secondaryContainer
                } else {
                    MaterialTheme.colorScheme.surfaceContainerHigh
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(SuimonTokens.InnerItemShape)
                    .clickable { hasReadChecked = !hasReadChecked },
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 12.dp),
                ) {
                    Checkbox(
                        checked = hasReadChecked,
                        onCheckedChange = { hasReadChecked = it },
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = stringResource(R.string.ritual_checkbox_label),
                        style = MaterialTheme.typography.bodyMedium,
                        color = if (hasReadChecked) {
                            MaterialTheme.colorScheme.onSecondaryContainer
                        } else {
                            MaterialTheme.colorScheme.onSurface
                        },
                    )
                }
            }

            Button(
                onClick = { dialogStage = RitualDialogStage.STEP2_PHRASE_TYPING },
                enabled = hasReadChecked && stage1Countdown == 0,
                shape = SuimonTokens.PillShape,
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.errorContainer,
                    contentColor = MaterialTheme.colorScheme.onErrorContainer,
                ),
                contentPadding = PaddingValues(horizontal = 20.dp, vertical = 12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .defaultMinSize(minHeight = SuimonTokens.ActionButtonHeight),
            ) {
                Text(
                    text = if (!hasReadChecked) {
                        stringResource(R.string.ritual_next_btn)
                    } else if (stage1Countdown > 0) {
                        stringResource(R.string.ritual_wait_countdown, stage1Countdown)
                    } else {
                        stringResource(R.string.ritual_next_btn)
                    },
                    style = MaterialTheme.typography.titleMedium,
                    textAlign = TextAlign.Center,
                )
            }

            FilledTonalButton(
                onClick = onCancelBackToFocus,
                shape = SuimonTokens.PillShape,
                contentPadding = PaddingValues(horizontal = 20.dp, vertical = 12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .defaultMinSize(minHeight = SuimonTokens.ActionButtonHeight),
            ) {
                Text(
                    text = stringResource(R.string.ritual_back_to_focus_btn),
                    style = MaterialTheme.typography.titleMedium,
                    textAlign = TextAlign.Center,
                )
            }
        }
    }

    when (dialogStage) {
        RitualDialogStage.STEP2_PHRASE_TYPING -> {
            Step2PhraseTypingDialog(
                appLanguage = appLanguage,
                targetPhrase = targetPhrase,
                onDismissed = { dialogStage = RitualDialogStage.NONE },
                onPhraseConfirmed = { typed ->
                    confirmedUserPhrase = typed
                    dialogStage = RitualDialogStage.STEP3_STATIONARY_HOLD
                },
            )
        }

        RitualDialogStage.STEP3_STATIONARY_HOLD -> {
            Step3StationaryHoldDialog(
                appLanguage = appLanguage,
                confirmedPhrase = confirmedUserPhrase,
                onDismissed = { dialogStage = RitualDialogStage.NONE },
                onHoldCompleted = { dialogStage = RitualDialogStage.STEP4_FINAL_AWARENESS },
            )
        }

        RitualDialogStage.STEP4_FINAL_AWARENESS -> {
            Step4FinalAwarenessDialog(
                appLanguage = appLanguage,
                onConfirmShutdown = onCompleteDeactivation,
                onStayFocused = onCancelBackToFocus,
            )
        }

        RitualDialogStage.NONE -> Unit
    }
}

/**
 * Stage 2 Dialog:
 * - Dismisses if the user accidentally taps outside (`dismissOnClickOutside = true`).
 * - Smooth typing with strict anti-paste (> 1 character insertion rejected).
 * - Once the typed phrase matches, starts a mandatory 10-second reflection timer before Continue unlocks.
 */
@Composable
private fun Step2PhraseTypingDialog(
    appLanguage: AppLanguage,
    targetPhrase: String,
    onDismissed: () -> Unit,
    onPhraseConfirmed: (String) -> Unit,
) {
    var typed by remember { mutableStateOf("") }
    var pasteRejected by remember { mutableStateOf(false) }
    var postMatchCountdown by remember { mutableIntStateOf(10) }

    val matched = typed.trim().equals(targetPhrase.trim(), ignoreCase = true)

    LaunchedEffect(matched) {
        if (!matched) {
            postMatchCountdown = 10
        } else {
            postMatchCountdown = 10
            while (postMatchCountdown > 0) {
                delay(1_000L)
                postMatchCountdown--
            }
        }
    }

    SuimonDialog(
        appLanguage = appLanguage,
        onDismissRequest = onDismissed,
        properties = DialogProperties(
            dismissOnBackPress = true,
            dismissOnClickOutside = true,
        ),
        icon = Icons.Outlined.Lock,
        iconTint = MaterialTheme.colorScheme.error,
        title = stringResource(R.string.ritual_step2_title),
        body = stringResource(R.string.ritual_step2_subtitle),
        content = {
            Column(
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Surface(
                    shape = SuimonTokens.InnerItemShape,
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = targetPhrase,
                        style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.SemiBold),
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.padding(12.dp),
                    )
                }

                TextField(
                    value = typed,
                    onValueChange = { incoming ->
                        val delta = incoming.length - typed.length
                        if (delta > 1) {
                            // Anti-paste: block multi-character insertion
                            pasteRejected = true
                        } else {
                            pasteRejected = false
                            typed = incoming
                        }
                    },
                    minLines = 3,
                    maxLines = 5,
                    shape = SuimonTokens.InnerItemShape,
                    colors = TextFieldDefaults.colors(
                        focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                        unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                        focusedIndicatorColor = Color.Transparent,
                        unfocusedIndicatorColor = Color.Transparent,
                    ),
                    placeholder = { Text(stringResource(R.string.ritual_step2_placeholder)) },
                    supportingText = {
                        val msg = when {
                            pasteRejected -> stringResource(R.string.ritual_step2_paste_blocked)
                            matched && postMatchCountdown > 0 -> stringResource(
                                R.string.ritual_step2_matched_wait,
                                postMatchCountdown,
                            )
                            matched -> stringResource(R.string.ritual_step2_matched_ready)
                            else -> stringResource(
                                R.string.ritual_step2_mismatch,
                                typed.length,
                                targetPhrase.length,
                            )
                        }
                        Text(
                            text = msg,
                            color = when {
                                pasteRejected -> MaterialTheme.colorScheme.error
                                matched -> MaterialTheme.colorScheme.primary
                                else -> MaterialTheme.colorScheme.onSurfaceVariant
                            },
                        )
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        actions = {
            SuimonDialogPrimaryButton(
                text = if (matched && postMatchCountdown > 0) {
                    stringResource(R.string.ritual_step2_wait_btn, postMatchCountdown)
                } else {
                    stringResource(R.string.ritual_step2_next_btn)
                },
                enabled = matched && postMatchCountdown == 0,
                onClick = { onPhraseConfirmed(typed.trim()) },
            )
            SuimonDialogTextButton(
                text = stringResource(R.string.btn_stay_focused),
                onClick = onDismissed,
            )
        },
    )
}

/**
 * Stage 3 Dialog:
 * - Quotes the user's own typed words back at them.
 * - Stationary 5-second hold button — lifting the finger early immediately resets progress to 0%.
 */
@Composable
private fun Step3StationaryHoldDialog(
    appLanguage: AppLanguage,
    confirmedPhrase: String,
    onDismissed: () -> Unit,
    onHoldCompleted: () -> Unit,
) {
    var heldMs by remember { mutableLongStateOf(0L) }
    var isHolding by remember { mutableStateOf(false) }
    var completed by remember { mutableStateOf(false) }

    val progress = (heldMs.toFloat() / 5_000f).coerceIn(0f, 1f)
    val animatedProgress by animateFloatAsState(targetValue = progress, label = "stationaryHoldProgress")

    LaunchedEffect(isHolding, completed) {
        if (!isHolding || completed) return@LaunchedEffect
        val startedAt = System.currentTimeMillis()
        while (isHolding && !completed) {
            heldMs = (System.currentTimeMillis() - startedAt).coerceAtMost(5_000L)
            if (heldMs >= 5_000L) {
                completed = true
                onHoldCompleted()
                break
            }
            delay(32L)
        }
    }

    SuimonDialog(
        appLanguage = appLanguage,
        onDismissRequest = onDismissed,
        properties = DialogProperties(
            dismissOnBackPress = true,
            dismissOnClickOutside = true,
        ),
        icon = Icons.Outlined.TouchApp,
        iconTint = MaterialTheme.colorScheme.error,
        title = stringResource(R.string.ritual_step3_title),
        body = stringResource(R.string.ritual_step3_subtitle),
        content = {
            Column(
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Surface(
                    shape = SuimonTokens.InnerItemShape,
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Text(
                            text = stringResource(R.string.ritual_step3_your_words_label),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = "“$confirmedPhrase”",
                            style = MaterialTheme.typography.bodyMedium.copy(fontStyle = FontStyle.Italic),
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                    }
                }

                LinearProgressIndicator(
                    progress = { animatedProgress },
                    color = MaterialTheme.colorScheme.error,
                    trackColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(8.dp)
                        .clip(SuimonTokens.PillShape),
                )

                val remainingSec = String.format(Locale.US, "%.1f", ((5_000L - heldMs).coerceAtLeast(0L)) / 1000f)
                val buttonLabel = if (isHolding) {
                    stringResource(R.string.ritual_step3_hold_btn_active, remainingSec)
                } else {
                    stringResource(R.string.ritual_step3_hold_btn_idle)
                }

                // Stationary full-width pill hold button with smooth fill progress and non-clipping text
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(IntrinsicSize.Min)
                        .defaultMinSize(minHeight = SuimonTokens.ActionButtonHeight)
                        .clip(SuimonTokens.PillShape)
                        .background(MaterialTheme.colorScheme.errorContainer)
                        .pointerInput(completed) {
                            if (completed) return@pointerInput
                            awaitEachGesture {
                                awaitFirstDown(requireUnconsumed = false)
                                isHolding = true
                                waitForUpOrCancellation()
                                isHolding = false
                                if (!completed) {
                                    heldMs = 0L
                                }
                            }
                        },
                ) {
                    Box(
                        modifier = Modifier
                            .align(Alignment.CenterStart)
                            .fillMaxHeight()
                            .fillMaxWidth(animatedProgress)
                            .background(MaterialTheme.colorScheme.error),
                    )
                    Text(
                        text = buttonLabel,
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                        color = if (animatedProgress > 0.5f) {
                            MaterialTheme.colorScheme.onError
                        } else {
                            MaterialTheme.colorScheme.onErrorContainer
                        },
                        textAlign = TextAlign.Center,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 20.dp, vertical = 12.dp),
                    )
                }

                Text(
                    text = stringResource(R.string.ritual_step3_hint),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        actions = {
            SuimonDialogTextButton(
                text = stringResource(R.string.btn_stay_focused),
                onClick = onDismissed,
            )
        },
    )
}

/**
 * Stage 4 Dialog:
 * - Strictly non-dismissable on outside touch or back press (`dismissOnClickOutside = false`,
 *   `dismissOnBackPress = false`) so accidental taps do not close it.
 * - Requires waiting 5 seconds before OK unlocks, then shuts down VPN & Always-On.
 */
@Composable
private fun Step4FinalAwarenessDialog(
    appLanguage: AppLanguage,
    onConfirmShutdown: () -> Unit,
    onStayFocused: () -> Unit,
) {
    var countdown by remember { mutableIntStateOf(5) }

    LaunchedEffect(Unit) {
        while (countdown > 0) {
            delay(1_000L)
            countdown--
        }
    }

    SuimonDialog(
        appLanguage = appLanguage,
        onDismissRequest = { /* Keep focus active — do not dismiss on accidental outside taps */ },
        properties = DialogProperties(
            dismissOnBackPress = false,
            dismissOnClickOutside = false,
        ),
        icon = Icons.Outlined.WarningAmber,
        iconTint = MaterialTheme.colorScheme.error,
        title = stringResource(R.string.ritual_step4_title),
        body = stringResource(R.string.ritual_step4_body),
        actions = {
            SuimonDialogDestructiveButton(
                text = if (countdown > 0) {
                    stringResource(R.string.ritual_step4_wait_btn, countdown)
                } else {
                    stringResource(R.string.ritual_step4_ok_btn)
                },
                enabled = countdown == 0,
                onClick = onConfirmShutdown,
            )
            SuimonDialogTextButton(
                text = stringResource(R.string.ritual_back_to_focus_btn),
                onClick = onStayFocused,
            )
        },
    )
}
