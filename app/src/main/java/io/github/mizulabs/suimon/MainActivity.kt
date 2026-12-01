package io.github.mizulabs.suimon

import android.Manifest
import android.annotation.SuppressLint
import android.content.ComponentName
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.mizulabs.suimon.admin.DeviceAdminHelper
import io.github.mizulabs.suimon.data.SuimonStateHolder
import io.github.mizulabs.suimon.ui.SuimonScreen
import io.github.mizulabs.suimon.ui.SuimonViewModel
import io.github.mizulabs.suimon.ui.theme.SuimonTheme

class MainActivity : ComponentActivity() {

    private val viewModel: SuimonViewModel by viewModels()
    private var activateAfterVpnGrant: Boolean = false

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val granted = result.resultCode == RESULT_OK || VpnService.prepare(this) == null
        viewModel.onVpnPermissionResult(
            granted = granted,
            activateImmediately = activateAfterVpnGrant,
        )
        activateAfterVpnGrant = false
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) {
        viewModel.refreshPermissions()
    }

    private val deviceAdminLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) {
        viewModel.refreshPermissions()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        setContent {
            SuimonTheme {
                val uiState by viewModel.uiState.collectAsStateWithLifecycle(
                    minActiveState = Lifecycle.State.RESUMED,
                )
                val lifecycleOwner = LocalLifecycleOwner.current

                DisposableEffect(lifecycleOwner) {
                    val observer = LifecycleEventObserver { _, event ->
                        if (event == Lifecycle.Event.ON_RESUME) {
                            viewModel.refreshPermissions()
                        }
                    }
                    lifecycleOwner.lifecycle.addObserver(observer)
                    onDispose {
                        lifecycleOwner.lifecycle.removeObserver(observer)
                    }
                }

                SuimonScreen(
                    state = uiState,
                    onRequestVpnPermission = ::requestVpnPermission,
                    onRequestNotificationPermission = ::requestNotificationPermission,
                    onRequestExactAlarmPermission = ::openExactAlarmSettings,
                    onRequestBatteryExemption = ::requestIgnoreBatteryOptimizations,
                    onRequestDeviceAdmin = ::requestDeviceAdminActivation,
                    onOpenDeviceAdminSettings = ::openDeviceAdminSettings,
                    onRequestOverlayPermission = ::openOverlayPermissionSettings,
                    onOpenAlwaysOnVpnSettings = ::openVpnSettings,
                    onSelectFirewallMode = viewModel::setFirewallMode,
                    onSelectDnsPreset = viewModel::selectDnsPreset,
                    onSaveCustomDns = viewModel::saveCustomDns,
                    onAddBlockedDomains = viewModel::addBlockedDomains,
                    onRemoveBlockedDomain = viewModel::removeBlockedDomain,
                    onActivateGate = viewModel::activateGateNow,
                    onLaunchDeactivationRitual = ::launchDeactivationRitual,
                    onSetScheduleEnabled = viewModel::setScheduleEnabled,
                    onUpdateScheduleTimes = viewModel::setScheduleTimes,
                    onSetRequireLockdownEnforcement = viewModel::setRequireLockdownEnforcement,
                    onSaveCustomDeactivationPhrase = viewModel::saveCustomDeactivationPhrase,
                    onSelectLanguage = viewModel::setAppLanguage,
                    onSearchQueryChange = viewModel::updateSearchQuery,
                    onToggleShowOnlyBlocked = viewModel::toggleShowOnlyBlocked,
                    onToggleShowSystemApps = viewModel::toggleShowSystemApps,
                    onToggleAppBlocked = viewModel::toggleAppBlocked,
                )
            }
        }

        handleRecoveryIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleRecoveryIntent(intent)
    }

    private fun handleRecoveryIntent(intent: Intent?) {
        if (intent?.getBooleanExtra(EXTRA_AUTO_PROMPT_VPN, false) == true) {
            intent.removeExtra(EXTRA_AUTO_PROMPT_VPN)
            requestVpnPermission(activateImmediately = true)
        }
    }

    private fun launchDeactivationRitual() {
        startActivity(Intent(this, DeactivationRitualActivity::class.java))
    }

    private fun requestVpnPermission(activateImmediately: Boolean) {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent == null) {
            viewModel.onVpnPermissionResult(granted = true, activateImmediately = activateImmediately)
        } else {
            activateAfterVpnGrant = activateImmediately
            vpnPermissionLauncher.launch(prepareIntent)
        }
    }

    private fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun openExactAlarmSettings() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val intent = Intent(Settings.ACTION_REQUEST_SCHEDULE_EXACT_ALARM).apply {
                data = Uri.parse("package:$packageName")
            }
            runCatching { startActivity(intent) }
        }
    }

    @SuppressLint("BatteryLife")
    private fun requestIgnoreBatteryOptimizations() {
        val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
            data = Uri.parse("package:$packageName")
        }
        runCatching { startActivity(intent) }.onFailure {
            runCatching { startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
        }
    }

    private fun requestDeviceAdminActivation() {
        val lang = viewModel.uiState.value.prefs.appLanguage
        runCatching {
            deviceAdminLauncher.launch(DeviceAdminHelper.buildActivationIntent(this, lang))
        }
    }

    private fun openDeviceAdminSettings() {
        val directIntent = Intent().apply {
            component = ComponentName(
                "com.android.settings",
                "com.android.settings.DeviceAdminSettings",
            )
        }
        runCatching { startActivity(directIntent) }.onFailure {
            runCatching { startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS)) }
        }
    }

    private fun openOverlayPermissionSettings() {
        val intent = Intent(
            Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
            Uri.parse("package:$packageName"),
        )
        runCatching { startActivity(intent) }
    }

    private fun openVpnSettings() {
        SuimonStateHolder.grantSettingsGraceWindow(15_000L)
        runCatching { startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }
    }

    companion object {
        const val EXTRA_AUTO_PROMPT_VPN = "io.github.mizulabs.suimon.EXTRA_AUTO_PROMPT_VPN"
        const val EXTRA_ENFORCE_LOCKDOWN = "io.github.mizulabs.suimon.EXTRA_ENFORCE_LOCKDOWN"
    }
}
