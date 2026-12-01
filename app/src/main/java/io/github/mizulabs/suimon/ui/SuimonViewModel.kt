package io.github.mizulabs.suimon.ui

import android.Manifest
import android.app.Application
import android.content.pm.PackageManager
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.mizulabs.suimon.admin.DeviceAdminHelper
import io.github.mizulabs.suimon.data.AppLanguage
import io.github.mizulabs.suimon.data.DnsPreset
import io.github.mizulabs.suimon.data.FirewallMode
import io.github.mizulabs.suimon.data.GateStatus
import io.github.mizulabs.suimon.data.InstalledApp
import io.github.mizulabs.suimon.data.InstalledAppsRepository
import io.github.mizulabs.suimon.data.SuimonPreferences
import io.github.mizulabs.suimon.data.SuimonPreferencesRepository
import io.github.mizulabs.suimon.data.SuimonStateHolder
import io.github.mizulabs.suimon.data.VpnRuntimeSnapshot
import io.github.mizulabs.suimon.R
import io.github.mizulabs.suimon.schedule.FocusSchedulePolicy
import io.github.mizulabs.suimon.schedule.FocusScheduler
import io.github.mizulabs.suimon.ui.i18n.withAppLanguage
import io.github.mizulabs.suimon.vpn.SuimonVpnService
import io.github.mizulabs.suimon.vpn.VpnController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

data class PermissionState(
    val hasVpnPermission: Boolean = false,
    val hasNotificationPermission: Boolean = true,
    val canScheduleExactAlarms: Boolean = true,
    val isIgnoringBatteryOptimizations: Boolean = true,
    val isDeviceAdminActive: Boolean = false,
    val isDeviceOwner: Boolean = false,
    val canDrawOverlays: Boolean = false,
)

data class AppFilterState(
    val searchQuery: String = "",
    val showSystemApps: Boolean = false,
    val showOnlyBlocked: Boolean = false,
)

data class SuimonUiState(
    val prefs: SuimonPreferences = SuimonPreferences(),
    val runtime: VpnRuntimeSnapshot = VpnRuntimeSnapshot(),
    val permissions: PermissionState = PermissionState(),
    val isWithinFocusWindow: Boolean = false,
    val isProtectionLocked: Boolean = false,
    val countdownTitle: String = "",
    val countdownFormatted: String = "00:00:00",
    val installedApps: List<InstalledApp> = emptyList(),
    val filteredApps: List<InstalledApp> = emptyList(),
    val isLoadingApps: Boolean = true,
    val filter: AppFilterState = AppFilterState(),
)

class SuimonViewModel(application: Application) : AndroidViewModel(application) {

    private val appContext = application.applicationContext
    private val preferencesRepository = SuimonPreferencesRepository(appContext)
    private val installedAppsRepository = InstalledAppsRepository(appContext)

    private val permissionsFlow = MutableStateFlow(readPermissions())
    private val installedAppsFlow = MutableStateFlow<List<InstalledApp>>(emptyList())
    private val isLoadingAppsFlow = MutableStateFlow(true)
    private val filterFlow = MutableStateFlow(AppFilterState())
    private val blockedPackagesStateFlow = MutableStateFlow<Set<String>>(emptySet())
    private val toggleMutex = Mutex()
    private var hasInitializedBlockedPackages = false

    private val clockFlow = flow {
        while (true) {
            emit(System.currentTimeMillis())
            delay(1_000L)
        }
    }

    // Only react to blockedPackages changes when the "Blocked" filter chip is explicitly active;
    // when browsing the normal list, toggling an app NEVER re-sorts or hides items.
    private val blockedFilterSetFlow = combine(
        filterFlow.map { it.showOnlyBlocked }.distinctUntilChanged(),
        blockedPackagesStateFlow,
    ) { showOnlyBlocked, blocked ->
        if (showOnlyBlocked) blocked else null
    }.distinctUntilChanged()

    private val filteredAppsBundleFlow = combine(
        installedAppsFlow,
        isLoadingAppsFlow,
        filterFlow,
        blockedFilterSetFlow,
    ) { apps, loading, filter, blockedFilterSet ->
        val query = filter.searchQuery.trim().lowercase()
        val filtered = apps.filter { app ->
            val passesSystemFilter = filter.showSystemApps || !app.isSystemApp || (blockedFilterSet != null && app.packageName in blockedFilterSet)
            val passesBlockedFilter = blockedFilterSet == null || app.packageName in blockedFilterSet
            val passesQuery = query.isEmpty() ||
                app.label.lowercase().contains(query) ||
                app.packageName.lowercase().contains(query)
            passesSystemFilter && passesBlockedFilter && passesQuery
        }
        Triple(filtered, loading, filter)
    }.flowOn(Dispatchers.Default)

    private val prefsWithBlockedFlow = combine(
        preferencesRepository.preferencesFlow,
        blockedPackagesStateFlow,
    ) { prefs, liveBlocked ->
        if (hasInitializedBlockedPackages) {
            prefs.copy(blockedPackages = liveBlocked)
        } else {
            prefs
        }
    }

    val uiState: StateFlow<SuimonUiState> = combine(
        prefsWithBlockedFlow,
        SuimonStateHolder.runtimeState,
        permissionsFlow,
        clockFlow,
        filteredAppsBundleFlow,
    ) { prefs, runtime, permissions, nowMillis, appsBundle ->
        val (filtered, loading, filter) = appsBundle
        val inWindow = FocusSchedulePolicy.isWithinFocusWindow(nowMillis, prefs)

        val (countdownTitle, remainingMillis) = computeCountdown(prefs, inWindow, nowMillis)

        val effectiveRuntime = if (runtime.status == GateStatus.NEEDS_PERMISSION && permissions.hasVpnPermission) {
            runtime.copy(status = if (SuimonVpnService.isTunnelActive) GateStatus.ACTIVE else GateStatus.STANDBY)
        } else {
            runtime
        }

        // Lock DNS, domain blocklist, app list, schedule & custom phrase whenever Gate is ACTIVE!
        val protectionLocked = effectiveRuntime.status == GateStatus.ACTIVE && !effectiveRuntime.isStandbyPassThrough

        SuimonUiState(
            prefs = prefs,
            runtime = effectiveRuntime,
            permissions = permissions,
            isWithinFocusWindow = inWindow,
            isProtectionLocked = protectionLocked,
            countdownTitle = countdownTitle,
            countdownFormatted = FocusSchedulePolicy.formatCountdown(remainingMillis),
            installedApps = installedAppsFlow.value,
            filteredApps = filtered,
            isLoadingApps = loading,
            filter = filter,
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(0L),
        initialValue = SuimonUiState(permissions = readPermissions()),
    )

    init {
        viewModelScope.launch {
            preferencesRepository.preferencesFlow
                .map { it.blockedPackages }
                .distinctUntilChanged()
                .collect { persisted ->
                    if (!hasInitializedBlockedPackages) {
                        blockedPackagesStateFlow.value = persisted
                        hasInitializedBlockedPackages = true
                    } else if (!toggleMutex.isLocked) {
                        blockedPackagesStateFlow.value = persisted
                    }
                }
        }
        loadApps()
        syncScheduleOnLaunch()
    }

    fun refreshPermissions() {
        val current = readPermissions()
        permissionsFlow.value = current
        SuimonVpnService.refreshSystemVpnFlagsNow()
        SuimonStateHolder.flushMetricsNow()
        viewModelScope.launch {
            val prefs = preferencesRepository.getSnapshot()
            val now = System.currentTimeMillis()
            FocusScheduler.rescheduleAll(appContext, prefs, now)
            if (current.hasVpnPermission &&
                FocusSchedulePolicy.shouldVpnBeActive(prefs, now) &&
                !SuimonVpnService.isTunnelActive &&
                !SuimonStateHolder.authorizedStopInProgress
            ) {
                VpnController.startVpn(appContext)
            }
        }
    }

    fun onVpnPermissionResult(granted: Boolean, activateImmediately: Boolean) {
        permissionsFlow.value = readPermissions()
        if (granted) {
            if (activateImmediately) {
                activateGateNow()
            } else {
                refreshPermissions()
            }
        }
    }

    fun setFirewallMode(mode: FirewallMode) {
        if (uiState.value.isProtectionLocked) return
        viewModelScope.launch {
            preferencesRepository.setFirewallMode(mode)
            VpnController.reloadConfigIfActive(appContext)
        }
    }

    fun selectDnsPreset(preset: DnsPreset) {
        if (uiState.value.isProtectionLocked) return
        viewModelScope.launch {
            preferencesRepository.setDnsPreset(preset)
            if (preset != DnsPreset.CUSTOM) {
                VpnController.reloadConfigIfActive(appContext)
            }
        }
    }

    fun saveCustomDns(primary: String, secondary: String) {
        if (uiState.value.isProtectionLocked) return
        if (!SuimonPreferences.isValidIpv4(primary)) return
        if (secondary.isNotBlank() && !SuimonPreferences.isValidIpv4(secondary)) return
        viewModelScope.launch {
            preferencesRepository.setCustomDns(primary, secondary)
            VpnController.reloadConfigIfActive(appContext)
        }
    }

    fun addBlockedDomains(rawInput: String) {
        if (uiState.value.isProtectionLocked) return
        val tokens = rawInput.split(",", "\n", " ")
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        if (tokens.isEmpty()) return
        viewModelScope.launch {
            var addedAny = false
            for (token in tokens) {
                if (preferencesRepository.addBlockedDomain(token)) {
                    addedAny = true
                }
            }
            if (addedAny) {
                VpnController.reloadConfigIfActive(appContext)
            }
        }
    }

    fun removeBlockedDomain(domain: String) {
        if (uiState.value.isProtectionLocked) return
        viewModelScope.launch {
            preferencesRepository.removeBlockedDomain(domain)
            VpnController.reloadConfigIfActive(appContext)
        }
    }

    fun activateGateNow() {
        viewModelScope.launch {
            val now = System.currentTimeMillis()
            val currentPrefs = preferencesRepository.getSnapshot()
            val inWindow = FocusSchedulePolicy.isWithinFocusWindow(now, currentPrefs)
            preferencesRepository.activateManualOrResumeSchedule(isWithinScheduleWindow = inWindow)

            val updatedPrefs = preferencesRepository.getSnapshot()
            FocusScheduler.rescheduleAll(appContext, updatedPrefs, now)
            VpnController.startVpn(appContext)
        }
    }

    fun setScheduleEnabled(enabled: Boolean) {
        if (uiState.value.isProtectionLocked) return
        viewModelScope.launch {
            val now = System.currentTimeMillis()
            preferencesRepository.setScheduleEnabled(enabled)
            val updatedPrefs = preferencesRepository.getSnapshot()
            FocusScheduler.rescheduleAll(appContext, updatedPrefs, now)
            FocusScheduler.syncVpnWithPolicy(appContext, updatedPrefs, now)
        }
    }

    fun setScheduleTimes(startHour: Int, startMinute: Int, endHour: Int, endMinute: Int) {
        if (uiState.value.isProtectionLocked) return
        viewModelScope.launch {
            val now = System.currentTimeMillis()
            preferencesRepository.setScheduleTimes(startHour, startMinute, endHour, endMinute)
            val updatedPrefs = preferencesRepository.getSnapshot()
            FocusScheduler.rescheduleAll(appContext, updatedPrefs, now)
            FocusScheduler.syncVpnWithPolicy(appContext, updatedPrefs, now)
        }
    }

    fun setRequireLockdownEnforcement(enabled: Boolean) {
        if (uiState.value.isProtectionLocked) return
        SuimonVpnService.refreshSystemVpnFlagsNow()
        viewModelScope.launch {
            preferencesRepository.setRequireLockdownEnforcement(enabled)
            VpnController.reloadConfigIfActive(appContext)
        }
    }

    fun saveCustomDeactivationPhrase(phrase: String) {
        if (uiState.value.isProtectionLocked) return
        val trimmed = phrase.trim()
        if (trimmed.isNotEmpty() && trimmed.length < SuimonPreferences.MIN_CUSTOM_PHRASE_LENGTH) return
        viewModelScope.launch {
            preferencesRepository.setCustomDeactivationPhrase(trimmed)
        }
    }

    fun setAppLanguage(language: AppLanguage) {
        SuimonStateHolder.currentLanguage = language
        io.github.mizulabs.suimon.vpn.SuimonNotifications.ensureChannels(appContext, language)
        viewModelScope.launch {
            preferencesRepository.setAppLanguage(language)
            VpnController.reloadConfigIfActive(appContext)
        }
    }

    fun toggleAppBlocked(packageName: String, blocked: Boolean) {
        if (uiState.value.isProtectionLocked) return
        hasInitializedBlockedPackages = true
        blockedPackagesStateFlow.update { current ->
            if (blocked) current + packageName else current - packageName
        }
        viewModelScope.launch {
            toggleMutex.withLock {
                preferencesRepository.setPackageBlocked(packageName, blocked)
                VpnController.reloadConfigIfActive(appContext)
            }
        }
    }

    fun updateSearchQuery(query: String) {
        filterFlow.value = filterFlow.value.copy(searchQuery = query)
    }

    fun toggleShowSystemApps() {
        filterFlow.value = filterFlow.value.copy(showSystemApps = !filterFlow.value.showSystemApps)
    }

    fun toggleShowOnlyBlocked() {
        filterFlow.value = filterFlow.value.copy(showOnlyBlocked = !filterFlow.value.showOnlyBlocked)
    }

    private fun loadApps() {
        viewModelScope.launch {
            isLoadingAppsFlow.value = true
            installedAppsFlow.value = installedAppsRepository.loadInstalledApps()
            isLoadingAppsFlow.value = false
        }
    }

    private fun syncScheduleOnLaunch() {
        viewModelScope.launch {
            val now = System.currentTimeMillis()
            preferencesRepository.clearExpiredOverride(now)
            val prefs = preferencesRepository.getSnapshot()
            FocusScheduler.rescheduleAll(appContext, prefs, now)
            if (VpnController.hasVpnPermission(appContext)) {
                FocusScheduler.syncVpnWithPolicy(appContext, prefs, now)
            }
        }
    }

    private fun computeCountdown(
        prefs: SuimonPreferences,
        inWindow: Boolean,
        nowMillis: Long,
    ): Pair<String, Long> {
        val localized = appContext.withAppLanguage(prefs.appLanguage)
        if (!prefs.scheduleEnabled) {
            return localized.getString(R.string.countdown_disabled) to 0L
        }
        return if (inWindow) {
            val endMillis = FocusSchedulePolicy.currentWindowEndMillis(nowMillis, prefs)
            val endLabel = FocusSchedulePolicy.formatTime(prefs.endHour, prefs.endMinute)
            val title = if (nowMillis < prefs.overrideBypassUntilEpochMillis) {
                localized.getString(R.string.countdown_paused_until, endLabel)
            } else {
                localized.getString(R.string.countdown_ends_in, endLabel)
            }
            title to (endMillis - nowMillis)
        } else {
            val startMillis = FocusSchedulePolicy.nextWindowStartMillis(nowMillis, prefs)
            val startLabel = FocusSchedulePolicy.formatTime(prefs.startHour, prefs.startMinute)
            localized.getString(R.string.countdown_starts_in, startLabel) to (startMillis - nowMillis)
        }
    }

    private fun readPermissions(): PermissionState {
        val hasVpn = VpnController.hasVpnPermission(appContext)
        val hasNotif = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                appContext,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
        val canExact = FocusScheduler.canScheduleExactAlarms(appContext)
        val powerManager = appContext.getSystemService(PowerManager::class.java)
        val ignoringBattery = powerManager?.isIgnoringBatteryOptimizations(appContext.packageName) ?: true
        val deviceAdminActive = DeviceAdminHelper.isAdminActive(appContext)
        val deviceOwner = DeviceAdminHelper.isDeviceOwner(appContext)
        val canDrawOverlays = Settings.canDrawOverlays(appContext)

        return PermissionState(
            hasVpnPermission = hasVpn,
            hasNotificationPermission = hasNotif,
            canScheduleExactAlarms = canExact,
            isIgnoringBatteryOptimizations = ignoringBattery,
            isDeviceAdminActive = deviceAdminActive,
            isDeviceOwner = deviceOwner,
            canDrawOverlays = canDrawOverlays,
        )
    }
}
