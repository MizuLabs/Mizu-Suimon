package io.github.mizulabs.suimon.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.Log
import androidx.core.app.ServiceCompat
import io.github.mizulabs.suimon.R
import io.github.mizulabs.suimon.admin.DeviceAdminHelper
import io.github.mizulabs.suimon.data.AppLanguage
import io.github.mizulabs.suimon.data.FirewallMode
import io.github.mizulabs.suimon.data.SuimonPreferences
import io.github.mizulabs.suimon.data.SuimonPreferencesRepository
import io.github.mizulabs.suimon.data.SuimonStateHolder
import io.github.mizulabs.suimon.schedule.FocusSchedulePolicy
import io.github.mizulabs.suimon.ui.i18n.withAppLanguage
import io.github.mizulabs.suimon.vpn.forwarder.Ipv4PacketUtils
import io.github.mizulabs.suimon.vpn.forwarder.LocalTcpForwarder
import io.github.mizulabs.suimon.vpn.forwarder.LocalUdpForwarder
import io.github.mizulabs.suimon.vpn.forwarder.UidResolver
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import java.io.FileDescriptor
import java.io.FileOutputStream
import java.io.InterruptedIOException
import java.net.DatagramSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Local VPN firewall with:
 * - Physical network tracking (`setUnderlyingNetworks`) so internet works immediately after reboot
 *   or Wi-Fi/Cellular switches.
 * - Zero-lag 0ms in-memory hot-reload when switching DNS presets or updating blocked domains/apps.
 * - Full-Tunnel Lockdown-Safe forwarding (`0.0.0.0/0` + protected TCP/UDP/DoH sockets).
 * - Multi-layer Chrome anti-bypass: QUIC UDP 443 drop, port 853 DoT drop, DoH IP + hostname blocking
 *   in BOTH DNS and multi-segment TLS ClientHello SNI.
 */
class SuimonVpnService : VpnService() {

    private enum class TunnelKind {
        SPLIT_PER_APP,
        FULL_TUNNEL,
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @OptIn(ExperimentalCoroutinesApi::class)
    private val dnsDispatcher = Dispatchers.IO.limitedParallelism(8)
    private val dnsBackpressureGate = Semaphore(permits = MAX_INFLIGHT_DNS_QUERIES)
    private val tunnelMutex = Mutex()
    private val tunWriteLock = Any()

    @Volatile
    private var tunnelSessionScope: CoroutineScope? = null

    private lateinit var preferencesRepository: SuimonPreferencesRepository
    private lateinit var uidResolver: UidResolver
    private val rstRateLimiter = TcpRstRateLimiter()
    private var screenReceiverRegistered = false

    private val screenStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                Intent.ACTION_SCREEN_OFF -> {
                    // Stop all background status polling and close idle DoH sockets so CPU enters Deep Sleep
                    stopComplianceMonitor()
                    activeDnsForwarder?.evictIdleConnections(forceCloseAll = true)
                    SuimonStateHolder.flushMetricsNow()
                }
                Intent.ACTION_SCREEN_ON -> {
                    refreshSystemVpnFlagsNow()
                    if (isTunnelActive && !isStandbyPassThroughMode) {
                        startComplianceMonitor()
                    }
                }
            }
        }
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private var packetLoopJob: Job? = null
    private var complianceMonitorJob: Job? = null
    private var tcpForwarder: LocalTcpForwarder? = null
    private var udpForwarder: LocalUdpForwarder? = null

    @Volatile
    private var activePhysicalNetwork: Network? = null
    private val physicalNetworksLock = Any()
    private val availablePhysicalNetworks = LinkedHashSet<Network>()
    private var defaultNetworkCallbackRegistered = false
    private var physicalNetworkCallbackRegistered = false

    @Volatile
    private var runningTunnelKind: TunnelKind? = null

    @Volatile
    private var activeDnsForwarder: LocalDnsForwarder? = null

    @Volatile
    private var activeBlockedDomains: Set<String> = emptySet()

    @Volatile
    private var activeBlockedPackages: Set<String> = emptySet()

    @Volatile
    private var isStandbyPassThroughMode: Boolean = false

    @Volatile
    private var requireLockdownEnforcementFlag: Boolean = true

    @Volatile
    private var authorizedStop = false

    private val defaultNetworkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            handlePhysicalCandidateUpdate(network, reason = "default-available")
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            if (isUsablePhysicalCapabilities(networkCapabilities)) {
                handlePhysicalCandidateUpdate(network, reason = "default-caps")
            }
        }

        override fun onLost(network: Network) {
            handlePhysicalNetworkLost(network, reason = "default-lost")
        }
    }

    private val physicalNetworkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            synchronized(physicalNetworksLock) {
                availablePhysicalNetworks.add(network)
            }
            reconcileActivePhysicalNetwork(reason = "physical-available")
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            synchronized(physicalNetworksLock) {
                if (isUsablePhysicalCapabilities(networkCapabilities)) {
                    availablePhysicalNetworks.add(network)
                } else {
                    availablePhysicalNetworks.remove(network)
                }
            }
            reconcileActivePhysicalNetwork(reason = "physical-caps")
        }

        override fun onLost(network: Network) {
            handlePhysicalNetworkLost(network, reason = "physical-lost")
        }
    }

    private fun isUsablePhysicalCapabilities(caps: NetworkCapabilities?): Boolean {
        if (caps == null) return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
    }

    private fun handlePhysicalCandidateUpdate(network: Network, reason: String) {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val caps = cm.getNetworkCapabilities(network)
        if (!isUsablePhysicalCapabilities(caps)) return
        synchronized(physicalNetworksLock) {
            availablePhysicalNetworks.add(network)
        }
        applyUnderlyingPhysicalNetwork(network, reason)
    }

    private fun handlePhysicalNetworkLost(network: Network, reason: String) {
        synchronized(physicalNetworksLock) {
            availablePhysicalNetworks.remove(network)
        }
        if (activePhysicalNetwork == network) {
            reconcileActivePhysicalNetwork(reason)
        }
    }

    private fun reconcileActivePhysicalNetwork(reason: String) {
        val best = findUnderlyingPhysicalNetwork()
        applyUnderlyingPhysicalNetwork(best, reason)
    }

    private fun applyUnderlyingPhysicalNetwork(network: Network?, reason: String) {
        val previous = activePhysicalNetwork
        if (previous == network) return
        activePhysicalNetwork = network
        Log.i(TAG, "Active physical network updated ($reason): $previous -> $network")
        if (isTunnelActive) {
            runCatching { setUnderlyingNetworks(network?.let { arrayOf(it) }) }
            activeDnsForwarder?.evictIdleConnections(forceCloseAll = true)
            activeDnsForwarder?.clearCache()
        }
    }

    override fun onCreate() {
        super.onCreate()
        liveServiceRef = this
        preferencesRepository = SuimonPreferencesRepository(applicationContext)
        uidResolver = UidResolver(applicationContext)
        SuimonNotifications.ensureChannels(this)
        activePhysicalNetwork = findUnderlyingPhysicalNetwork()
        registerPhysicalNetworkCallback()
        registerScreenStateReceiver()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        Log.i(TAG, "onStartCommand action=$action flags=$flags")

        if (action == ACTION_STOP_FULL_DEACTIVATE) {
            authorizedStop = true
            SuimonStateHolder.authorizedStopInProgress = true
            VpnController.cancelPendingReconnect(applicationContext)
            SuimonNotifications.cancelLockdownAlert(applicationContext)
            DeviceAdminHelper.tryClearAlwaysOnLockdown(applicationContext)
            serviceScope.launch {
                tunnelMutex.withLock {
                    teardownTunnelLocked()
                }
                SuimonStateHolder.setStandby()
                SuimonStateHolder.authorizedStopInProgress = false
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            return START_NOT_STICKY
        }

        if (action == ACTION_STOP_AUTHORIZED) {
            authorizedStop = true
            SuimonStateHolder.authorizedStopInProgress = true
            VpnController.cancelPendingReconnect(applicationContext)
            SuimonNotifications.cancelLockdownAlert(applicationContext)
            DeviceAdminHelper.tryClearAlwaysOnLockdown(applicationContext)
            serviceScope.launch {
                val alwaysOnNow = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && isAlwaysOn
                val lockdownNow = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && isLockdownEnabled
                if (alwaysOnNow || lockdownNow) {
                    // Keep tunnel alive in unfiltered Pass-Through Standby so Android's Always-On /
                    // Block-Without-VPN never kills internet or pops "Can't connect to always-on VPN"!
                    val prefs = preferencesRepository.getSnapshot()
                    SuimonStateHolder.currentLanguage = prefs.appLanguage
                    val localized = applicationContext.withAppLanguage(prefs.appLanguage)
                    val startLabel = FocusSchedulePolicy.formatTime(prefs.startHour, prefs.startMinute)
                    tunnelMutex.withLock {
                        isStandbyPassThroughMode = true
                        establishOrHotReloadTunnelLocked(prefs, isReload = true, forceStandbyPassThrough = true)
                    }
                    promoteToForeground(
                        title = localized.getString(R.string.notif_standby_title),
                        body = localized.getString(R.string.notif_standby_body, startLabel),
                        language = prefs.appLanguage,
                    )
                    SuimonStateHolder.setStandbyPassThrough(
                        isAlwaysOn = alwaysOnNow,
                        isLockdown = lockdownNow,
                        note = localized.getString(R.string.status_note_standby_always_on, startLabel),
                    )
                    stopComplianceMonitor()
                    SuimonStateHolder.authorizedStopInProgress = false
                } else {
                    tunnelMutex.withLock {
                        teardownTunnelLocked()
                    }
                    SuimonStateHolder.setStandby()
                    SuimonStateHolder.authorizedStopInProgress = false
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
            return START_NOT_STICKY
        }

        authorizedStop = false
        SuimonStateHolder.authorizedStopInProgress = false
        val initialLang = SuimonStateHolder.currentLanguage
        val initialLocalized = applicationContext.withAppLanguage(initialLang)
        promoteToForeground(
            title = initialLocalized.getString(R.string.notif_active_title),
            body = initialLocalized.getString(R.string.notif_starting),
            language = initialLang,
        )

        serviceScope.launch {
            val prefs = preferencesRepository.getSnapshot()
            SuimonStateHolder.currentLanguage = prefs.appLanguage
            val localized = applicationContext.withAppLanguage(prefs.appLanguage)
            val now = System.currentTimeMillis()
            preferencesRepository.clearExpiredOverride(now)
            requireLockdownEnforcementFlag = prefs.requireLockdownEnforcement

            val alwaysOnNow = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && isAlwaysOn
            val lockdownNow = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && isLockdownEnabled
            val startedBySystemAlwaysOn = action == SERVICE_INTERFACE || alwaysOnNow || lockdownNow

            val shouldRunFocus = FocusSchedulePolicy.shouldVpnBeActive(prefs, now)
            if (!shouldRunFocus && !startedBySystemAlwaysOn) {
                Log.i(TAG, "Focus policy says VPN should be inactive; stopping gracefully.")
                authorizedStop = true
                tunnelMutex.withLock {
                    teardownTunnelLocked()
                }
                SuimonNotifications.cancelLockdownAlert(applicationContext)
                SuimonStateHolder.setStandby()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return@launch
            }

            if (prepare(applicationContext) != null) {
                Log.w(TAG, "VPN permission missing; cannot establish tunnel.")
                SuimonStateHolder.setNeedsPermission(
                    localized.getString(R.string.status_note_vpn_revoked),
                )
                if (action == ACTION_RECONNECT) {
                    VpnController.launchRecoveryUiNow(applicationContext)
                } else {
                    SuimonNotifications.showPermissionRequiredAlert(applicationContext, prefs.appLanguage)
                }
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return@launch
            }

            if (shouldRunFocus) {
                DeviceAdminHelper.tryEnforceAlwaysOnLockdown(applicationContext)
            }

            val standbyPassThrough = !shouldRunFocus && startedBySystemAlwaysOn
            val isReload = action == ACTION_RELOAD_CONFIG
            val established = tunnelMutex.withLock {
                isStandbyPassThroughMode = standbyPassThrough
                if (!isReload && isTunnelActive && vpnInterface != null) {
                    val desiredKind = desiredTunnelKind(prefs, lockdownNow || standbyPassThrough)
                    if (runningTunnelKind == desiredKind) {
                        hotSwapRuntimeConfigLocked(prefs, lockdownNow, standbyPassThrough)
                        return@withLock buildTunnelResult(prefs, lockdownNow, standbyPassThrough)
                    }
                }
                establishOrHotReloadTunnelLocked(prefs, isReload, standbyPassThrough)
            }

            if (established == null) {
                Log.e(TAG, "Builder.establish() returned null; scheduling reconnect.")
                val attempt = (intent?.getIntExtra(EXTRA_RECONNECT_ATTEMPT, 0) ?: 0) + 1
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                VpnController.scheduleAutoReconnect(applicationContext, attempt = attempt)
                return@launch
            }

            val updatedAlwaysOn = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && isAlwaysOn
            val updatedLockdown = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && isLockdownEnabled

            SuimonNotifications.cancelPermissionAlert(applicationContext)
            VpnController.cancelPendingReconnect(applicationContext)

            if (standbyPassThrough) {
                val startLabel = FocusSchedulePolicy.formatTime(prefs.startHour, prefs.startMinute)
                promoteToForeground(
                    title = localized.getString(R.string.notif_standby_title),
                    body = localized.getString(R.string.notif_standby_body, startLabel),
                    language = prefs.appLanguage,
                )
                SuimonNotifications.cancelLockdownAlert(applicationContext)
                SuimonStateHolder.setStandbyPassThrough(
                    isAlwaysOn = updatedAlwaysOn,
                    isLockdown = updatedLockdown,
                    note = localized.getString(R.string.status_note_standby_always_on, startLabel),
                )
                // Zero periodic polling in Standby — flags refresh immediately on Screen-On & Activity resume!
                stopComplianceMonitor()
            } else {
                promoteToForeground(
                    title = localized.getString(R.string.notif_active_title),
                    body = established.modeSummary,
                    language = prefs.appLanguage,
                )
                SuimonStateHolder.setActive(
                    blockedCount = established.activeRuleCount,
                    isAlwaysOn = updatedAlwaysOn,
                    isLockdown = updatedLockdown,
                )
                startComplianceMonitor()
            }
        }

        return START_STICKY
    }

    override fun onRevoke() {
        Log.w(TAG, "onRevoke() invoked by Android system (authorizedStop=$authorizedStop)")
        val wasAuthorized = authorizedStop || SuimonStateHolder.authorizedStopInProgress
        isTunnelActive = false

        serviceScope.launch {
            tunnelMutex.withLock {
                teardownTunnelLocked()
            }
            if (!wasAuthorized) {
                val prefs = preferencesRepository.getSnapshot()
                val now = System.currentTimeMillis()
                if (FocusSchedulePolicy.shouldVpnBeActive(prefs, now)) {
                    Log.i(TAG, "VPN disconnected/forgotten externally during focus; recovering immediately!")
                    if (prepare(applicationContext) != null) {
                        val localized = applicationContext.withAppLanguage(prefs.appLanguage)
                        SuimonStateHolder.setNeedsPermission(
                            localized.getString(R.string.status_note_vpn_revoked),
                        )
                        VpnController.launchRecoveryUiNow(applicationContext)
                    } else {
                        // Single debounced reconnect + delayed WorkManager safety net (no 3x race!)
                        VpnController.scheduleAutoReconnect(
                            context = applicationContext,
                            attempt = 1,
                            overrideDelayMs = 1_000L,
                        )
                        VpnController.triggerImmediateWatchdogRecovery(applicationContext, delaySeconds = 4L)
                    }
                } else {
                    SuimonStateHolder.setStandby()
                }
            } else {
                SuimonStateHolder.setStandby()
            }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        Log.i(TAG, "onTaskRemoved() — arming multi-layer self-healing watchdog")
        if (!authorizedStop && !SuimonStateHolder.authorizedStopInProgress) {
            serviceScope.launch {
                val prefs = preferencesRepository.getSnapshot()
                if (FocusSchedulePolicy.shouldVpnBeActive(prefs, System.currentTimeMillis())) {
                    VpnController.scheduleWatchdogRestart(
                        context = applicationContext,
                        delayMs = 1_200L,
                        attempt = 1,
                        alsoSendBroadcastNow = false,
                    )
                    VpnController.triggerImmediateWatchdogRecovery(applicationContext, delaySeconds = 3L)
                }
            }
        }
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        Log.i(TAG, "onDestroy() authorizedStop=$authorizedStop")
        if (liveServiceRef === this) {
            liveServiceRef = null
        }
        val wasAuthorized = authorizedStop || SuimonStateHolder.authorizedStopInProgress
        unregisterPhysicalNetworkCallback()
        unregisterScreenStateReceiver()
        stopComplianceMonitor()
        rstRateLimiter.clear()
        tunnelSessionScope?.cancel()
        tunnelSessionScope = null
        isTunnelActive = false
        isReloadingConfig = false
        runningTunnelKind = null
        packetLoopJob?.cancel()
        tcpForwarder?.closeAll()
        udpForwarder?.closeAll()
        runCatching { vpnInterface?.close() }
        vpnInterface = null

        if (!wasAuthorized) {
            CoroutineScope(Dispatchers.IO).launch {
                val prefs = preferencesRepository.getSnapshot()
                if (FocusSchedulePolicy.shouldVpnBeActive(prefs, System.currentTimeMillis())) {
                    VpnController.scheduleAutoReconnect(
                        context = applicationContext,
                        attempt = 1,
                        overrideDelayMs = 1_200L,
                    )
                    VpnController.triggerImmediateWatchdogRecovery(applicationContext, delaySeconds = 4L)
                }
            }
        }
        serviceScope.cancel()
        super.onDestroy()
    }

    private data class TunnelResult(
        val activeRuleCount: Int,
        val modeSummary: String,
    )

    private fun desiredTunnelKind(prefs: SuimonPreferences, lockdownEnabled: Boolean): TunnelKind {
        return if (prefs.firewallMode == FirewallMode.FORCE_DNS || lockdownEnabled) {
            TunnelKind.FULL_TUNNEL
        } else {
            TunnelKind.SPLIT_PER_APP
        }
    }

    private fun establishOrHotReloadTunnelLocked(
        prefs: SuimonPreferences,
        isReload: Boolean,
        forceStandbyPassThrough: Boolean = false,
    ): TunnelResult? {
        val lockdownEnabled = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && isLockdownEnabled
        val desiredKind = desiredTunnelKind(prefs, lockdownEnabled || forceStandbyPassThrough)

        if (isReload && isTunnelActive && vpnInterface != null &&
            runningTunnelKind == TunnelKind.FULL_TUNNEL && desiredKind == TunnelKind.FULL_TUNNEL
        ) {
            Log.i(TAG, "Hot-reloading DNS/blocklist in-memory (0ms, zero tunnel drop, standby=$forceStandbyPassThrough)")
            hotSwapRuntimeConfigLocked(prefs, lockdownEnabled, forceStandbyPassThrough)
            return buildTunnelResult(prefs, lockdownEnabled, forceStandbyPassThrough)
        }

        if (isReload) {
            isReloadingConfig = true
        }
        try {
            return when (desiredKind) {
                TunnelKind.FULL_TUNNEL -> establishFullTunnelForwarding(prefs, lockdownEnabled, forceStandbyPassThrough)
                TunnelKind.SPLIT_PER_APP -> establishPerAppSplitTunnel(prefs)
            }
        } finally {
            isReloadingConfig = false
        }
    }

    @Volatile
    private var activeDnsSignature: String = ""

    private fun hotSwapRuntimeConfigLocked(
        prefs: SuimonPreferences,
        lockdownEnabled: Boolean,
        standbyPassThrough: Boolean = false,
    ) {
        val wasStandby = isStandbyPassThroughMode
        val newDnsSignature = if (standbyPassThrough) {
            "STANDBY"
        } else {
            "${prefs.dnsPreset.name}:${prefs.effectivePrimaryDns}:${prefs.effectiveSecondaryDns}"
        }
        val dnsChanged = activeDnsSignature != newDnsSignature
        activeDnsSignature = newDnsSignature

        isStandbyPassThroughMode = standbyPassThrough
        requireLockdownEnforcementFlag = prefs.requireLockdownEnforcement
        activeBlockedDomains = if (standbyPassThrough) emptySet() else prefs.blockedDomains
        activeBlockedPackages = if (!standbyPassThrough && prefs.firewallMode == FirewallMode.PER_APP_BLOCK) {
            prefs.blockedPackages
        } else {
            emptySet()
        }
        activeDnsForwarder?.close()
        activeDnsForwarder = LocalDnsForwarder(
            protectAndBindUdp = { socket -> protectAndBindUdpSocket(socket) },
            protectAndBindTcp = { socket -> protectAndBindTcpSocket(socket) },
            primaryDns = if (standbyPassThrough) "1.1.1.1" else prefs.effectivePrimaryDns,
            secondaryDns = if (standbyPassThrough) "8.8.8.8" else prefs.effectiveSecondaryDns,
            dohHost = if (standbyPassThrough) "cloudflare-dns.com" else prefs.dnsPreset.dohHost,
            dohPath = if (standbyPassThrough) "/dns-query" else prefs.dnsPreset.dohPath,
            reaperScope = tunnelSessionScope ?: serviceScope,
            dnsDispatcher = dnsDispatcher,
        )
        uidResolver.clearCache()
        rstRateLimiter.clear()

        // Kill stale Chrome HTTP/2 keep-alive sockets immediately so newly blocked sites or
        // newly selected DNS filters take effect on already-open tabs!
        if (!standbyPassThrough) {
            if (wasStandby || dnsChanged) {
                tcpForwarder?.resetAllSessions()
            } else {
                tcpForwarder?.resetBlockedSessions(prefs.blockedDomains)
            }
        }

        activePhysicalNetwork?.let { net ->
            runCatching { setUnderlyingNetworks(arrayOf(net)) }
        }
    }

    private fun buildTunnelResult(
        prefs: SuimonPreferences,
        lockdownEnabled: Boolean,
        standbyPassThrough: Boolean = false,
    ): TunnelResult {
        val localized = applicationContext.withAppLanguage(prefs.appLanguage)
        if (standbyPassThrough) {
            val startLabel = FocusSchedulePolicy.formatTime(prefs.startHour, prefs.startMinute)
            return TunnelResult(
                activeRuleCount = 0,
                modeSummary = localized.getString(R.string.notif_standby_body, startLabel),
            )
        }
        val dnsLabel = if (prefs.dnsPreset.primaryIp.isNotEmpty()) {
            prefs.dnsPreset.displayName
        } else {
            prefs.effectivePrimaryDns
        }
        val summary = if (prefs.firewallMode == FirewallMode.FORCE_DNS) {
            localized.getString(R.string.notif_force_dns_body, dnsLabel, prefs.blockedDomains.size)
        } else {
            localized.getString(R.string.notif_per_app_body, prefs.blockedPackages.size)
        }
        val ruleCount = if (prefs.firewallMode == FirewallMode.FORCE_DNS) {
            prefs.blockedDomains.size
        } else {
            prefs.blockedPackages.size
        }
        return TunnelResult(activeRuleCount = ruleCount, modeSummary = summary)
    }

    private fun establishPerAppSplitTunnel(prefs: SuimonPreferences): TunnelResult? {
        val builder = Builder()
            .setSession("Suimon Local Firewall")
            .setMtu(TUN_MTU)
            .setBlocking(false)
            .addAddress(LOCAL_IPV4_ADDRESS, 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer(LOCAL_DNS_SINKHOLE)
            .addAddress(LOCAL_IPV6_ADDRESS, 128)
            .addRoute("::", 0)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        var appliedBlockedApps = 0
        for (pkg in prefs.blockedPackages) {
            if (pkg == packageName) continue
            try {
                builder.addAllowedApplication(pkg)
                appliedBlockedApps++
            } catch (_: PackageManager.NameNotFoundException) {
                // Skip uninstalled package
            }
        }

        if (appliedBlockedApps == 0) {
            runCatching { builder.addAllowedApplication(packageName) }
        }

        val newInterface = builder.establish() ?: return null
        tcpForwarder?.closeAll()
        udpForwarder?.closeAll()
        tcpForwarder = null
        udpForwarder = null
        activeDnsForwarder?.close()
        activeDnsForwarder = null
        activeBlockedDomains = prefs.blockedDomains
        activeBlockedPackages = prefs.blockedPackages
        runningTunnelKind = TunnelKind.SPLIT_PER_APP

        val sessionScope = resetTunnelSessionScopeLocked()
        swapInterfaceAndStartLoop(newInterface, sessionScope) { pfd, activeSessionScope ->
            startPerAppBlackholeLoop(activeSessionScope, pfd)
        }

        val localized = applicationContext.withAppLanguage(prefs.appLanguage)
        val summary = localized.getString(R.string.notif_per_app_body, appliedBlockedApps)
        return TunnelResult(activeRuleCount = appliedBlockedApps, modeSummary = summary)
    }

    private fun establishFullTunnelForwarding(
        prefs: SuimonPreferences,
        lockdownEnabled: Boolean,
        standbyPassThrough: Boolean = false,
    ): TunnelResult? {
        val builder = Builder()
            .setSession(if (standbyPassThrough) "Suimon Always-On Standby" else "Suimon Lockdown-Safe Firewall")
            .setMtu(TUN_MTU)
            .setBlocking(false)
            .addAddress(LOCAL_IPV4_ADDRESS, 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer(LOCAL_DNS_SINKHOLE)
            // Capture IPv6 default route too and silently drop IPv6 packets in the loop so
            // cellular dual-stack traffic cannot bypass IPv4 filtering/DNS enforcement.
            .addAddress(LOCAL_IPV6_ADDRESS, 128)
            .addRoute("::", 0)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        val physNet = activePhysicalNetwork ?: findUnderlyingPhysicalNetwork().also {
            activePhysicalNetwork = it
        }
        if (physNet != null) {
            runCatching { builder.setUnderlyingNetworks(arrayOf(physNet)) }
        }

        val newInterface = builder.establish() ?: return null
        val sessionScope = resetTunnelSessionScopeLocked()
        val output = FileOutputStream(newInterface.fileDescriptor)
        val tunWriter: (ByteArray, Int) -> Unit = { bytes, len ->
            if (isTunnelActive && len > 0) {
                synchronized(tunWriteLock) {
                    runCatching { output.write(bytes, 0, len) }
                }
            }
        }

        hotSwapRuntimeConfigLocked(prefs, lockdownEnabled, standbyPassThrough)

        val newTcpForwarder = LocalTcpForwarder(
            scope = sessionScope,
            protectSocket = { socket -> protectAndBindTcpSocket(socket) },
            writeToTun = tunWriter,
            rstRateLimiter = rstRateLimiter,
            isFilterActiveProvider = { !isStandbyPassThroughMode },
            blockedDomainsProvider = { activeBlockedDomains },
            onSniBlocked = { SuimonStateHolder.incrementSniBlocked() },
            onDohBlocked = { SuimonStateHolder.incrementDohDotBlocked() },
        )
        val newUdpForwarder = LocalUdpForwarder(
            scope = sessionScope,
            protectSocket = { socket -> protectAndBindUdpSocket(socket) },
            writeToTun = tunWriter,
        )

        tcpForwarder?.closeAll()
        udpForwarder?.closeAll()
        tcpForwarder = newTcpForwarder
        udpForwarder = newUdpForwarder
        runningTunnelKind = TunnelKind.FULL_TUNNEL

        swapInterfaceAndStartLoop(newInterface, sessionScope) { pfd, activeSessionScope ->
            startFullTunnelForwardingLoop(
                sessionScope = activeSessionScope,
                pfd = pfd,
                output = output,
                tcp = newTcpForwarder,
                udp = newUdpForwarder,
            )
        }

        return buildTunnelResult(prefs, lockdownEnabled, standbyPassThrough)
    }

    private fun isScreenInteractive(): Boolean {
        val pm = getSystemService(PowerManager::class.java) ?: return true
        return pm.isInteractive
    }

    private fun startComplianceMonitor() {
        complianceMonitorJob?.cancel()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return
        if (isStandbyPassThroughMode || !isScreenInteractive()) return
        complianceMonitorJob = serviceScope.launch(Dispatchers.IO) {
            var lastNudgeAtMs = 0L
            while (isActive && isTunnelActive && !isStandbyPassThroughMode && isScreenInteractive()) {
                // Self-heal check: if TUN read loop died unexpectedly, reload!
                if (packetLoopJob?.isActive != true) {
                    Log.w(TAG, "TUN packet loop stopped unexpectedly; triggering tunnel recovery")
                    VpnController.reloadConfigIfActive(applicationContext)
                    break
                }

                val alwaysOn = isAlwaysOn
                val lockdown = isLockdownEnabled
                SuimonStateHolder.updateSystemVpnFlags(alwaysOn, lockdown)

                val nonCompliant = requireLockdownEnforcementFlag && (!alwaysOn || !lockdown)
                if (nonCompliant) {
                    val now = System.currentTimeMillis()
                    if (!SuimonStateHolder.isWithinSettingsGraceWindow(now) &&
                        (now - lastNudgeAtMs) >= LOCKDOWN_NUDGE_INTERVAL_MS
                    ) {
                        lastNudgeAtMs = now
                        VpnController.nudgeLockdownCompliance(
                            context = applicationContext,
                            missingAlwaysOn = !alwaysOn,
                            missingLockdown = !lockdown,
                        )
                    }
                    delay(LOCKDOWN_NUDGE_INTERVAL_MS)
                } else {
                    SuimonNotifications.cancelLockdownAlert(applicationContext)
                    // Relaxed cadence while compliant & screen-on; pauses completely on ACTION_SCREEN_OFF
                    delay(COMPLIANT_MONITOR_INTERVAL_MS)
                }
            }
        }
    }

    private fun stopComplianceMonitor() {
        complianceMonitorJob?.cancel()
        complianceMonitorJob = null
    }

    private fun resetTunnelSessionScopeLocked(): CoroutineScope {
        tunnelSessionScope?.cancel()
        val created = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        tunnelSessionScope = created
        return created
    }

    private fun swapInterfaceAndStartLoop(
        newInterface: ParcelFileDescriptor,
        sessionScope: CoroutineScope,
        loopStarter: (ParcelFileDescriptor, CoroutineScope) -> Job,
    ) {
        packetLoopJob?.cancel()
        runCatching { vpnInterface?.close() }
        vpnInterface = newInterface
        isTunnelActive = true
        packetLoopJob = loopStarter(newInterface, sessionScope)
    }

    private fun teardownTunnelLocked() {
        isTunnelActive = false
        runningTunnelKind = null
        stopComplianceMonitor()
        packetLoopJob?.cancel()
        packetLoopJob = null
        tunnelSessionScope?.cancel()
        tunnelSessionScope = null
        tcpForwarder?.closeAll()
        tcpForwarder = null
        udpForwarder?.closeAll()
        udpForwarder = null
        activeDnsForwarder?.close()
        activeDnsForwarder = null
        runCatching { vpnInterface?.close() }
        vpnInterface = null
    }

    /**
     * Kernel-blocking TUN packet reader using `Os.poll(StructPollfd[], -1)` + wakeup pipe (`Os.pipe()`).
     *
     * Android's `VpnService.Builder.establish()` defaults to `O_NONBLOCK`, where raw
     * `FileInputStream.read()` returns `0` (`EAGAIN`) immediately in microseconds and pegs a CPU
     * core at 100%. Gating every read with `Os.poll(..., timeout = -1)` puts the reader thread into
     * true Linux kernel `SLEEPING` state (0% CPU) until a packet arrives (`POLLIN`) or [signalStop]
     * wakes the control pipe.
     */
    private class BlockingTunReader(pfd: ParcelFileDescriptor) {
        private val tunFd: FileDescriptor = pfd.fileDescriptor
        private val pipeFds: Array<FileDescriptor> = Os.pipe()
        private val wakeupReadFd: FileDescriptor = pipeFds[0]
        private val wakeupWriteFd: FileDescriptor = pipeFds[1]
        private val closed = AtomicBoolean(false)

        private val tunPollFd = StructPollfd().apply {
            fd = tunFd
            events = OsConstants.POLLIN.toShort()
        }
        private val wakePollFd = StructPollfd().apply {
            fd = wakeupReadFd
            events = OsConstants.POLLIN.toShort()
        }
        private val pollFds: Array<StructPollfd> = arrayOf(tunPollFd, wakePollFd)
        private var consecutiveZeroReads = 0

        var packetsRead: Long = 0L
            private set
        var pollWakeups: Long = 0L
            private set
        var zeroReadCount: Long = 0L
            private set

        /**
         * Blocks in Linux kernel `poll(2)` until a packet is ready on `/dev/tun`, then reads it
         * directly into [buffer] via `Os.read()` with zero heap allocations.
         * Returns `> 0` packet length, or `-1` when stopped / EOF / error.
         */
        fun readPacketBlocking(buffer: ByteArray): Int {
            while (!closed.get()) {
                tunPollFd.revents = 0
                wakePollFd.revents = 0

                val ready = try {
                    // 100% blocking kernel sleep (timeout = -1 -> Linux thread state S / SLEEPING)
                    Os.poll(pollFds, -1)
                } catch (e: ErrnoException) {
                    if (e.errno == OsConstants.EINTR) continue
                    return -1
                }
                pollWakeups++

                if (closed.get()) return -1

                val wakeEvents = wakePollFd.revents.toInt()
                if (wakeEvents != 0) {
                    return -1
                }

                val tunEvents = tunPollFd.revents.toInt()
                if ((tunEvents and (OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL)) != 0) {
                    return -1
                }

                if (ready > 0 && (tunEvents and OsConstants.POLLIN) != 0) {
                    val n = try {
                        Os.read(tunFd, buffer, 0, buffer.size)
                    } catch (e: ErrnoException) {
                        if (e.errno == OsConstants.EAGAIN ||
                            e.errno == OsConstants.EINTR
                        ) {
                            0
                        } else {
                            return -1
                        }
                    } catch (_: InterruptedIOException) {
                        if (closed.get()) return -1
                        0
                    }

                    if (n > 0) {
                        consecutiveZeroReads = 0
                        packetsRead++
                        return n
                    }
                    if (n < 0) {
                        return -1
                    }

                    // Safety net: if POLLIN fired yet read returned 0/EAGAIN repeatedly, avoid spin
                    zeroReadCount++
                    consecutiveZeroReads++
                    if (consecutiveZeroReads >= 10) {
                        consecutiveZeroReads = 0
                        runCatching { Thread.sleep(1L) }
                    }
                }
            }
            return -1
        }

        fun signalStop() {
            if (!closed.compareAndSet(false, true)) return
            // Write 1 byte + close write end so Os.poll() wakes immediately with POLLIN|POLLHUP
            runCatching { Os.write(wakeupWriteFd, WAKE_BYTE, 0, 1) }
            runCatching { Os.close(wakeupWriteFd) }
        }

        fun closePipeResources() {
            signalStop()
            runCatching { Os.close(wakeupReadFd) }
        }

        companion object {
            private val WAKE_BYTE = byteArrayOf(1)
        }
    }

    /**
     * Pure zero-allocation, zero-coroutine Blackhole Drop loop for Per-App Firewall (`SPLIT_PER_APP`) mode.
     *
     * No NIO Selector threads (`LocalTcpForwarder` / `LocalUdpForwarder`) or DNS forwarders run in
     * this mode. Blocked apps' packets are read via kernel-blocking `Os.poll(..., -1)` into a single
     * pre-allocated buffer and dropped immediately without allocating objects or sending replies.
     */
    private fun startPerAppBlackholeLoop(
        sessionScope: CoroutineScope,
        pfd: ParcelFileDescriptor,
    ): Job {
        return sessionScope.launch(Dispatchers.IO) {
            val buffer = ByteArray(PACKET_BUFFER_SIZE)
            val reader = BlockingTunReader(pfd)
            val completionHandle = coroutineContext[Job]?.invokeOnCompletion { reader.signalStop() }

            Log.i(TAG, "Per-app blackhole TUN loop started (kernel Os.poll blocking)")
            try {
                while (isActive && isTunnelActive) {
                    val length = reader.readPacketBlocking(buffer)
                    if (length < 0) break
                    if (length < 20) continue

                    // Zero-allocation counter classification on raw IP/transport header bytes, then drop
                    val version = (buffer[0].toInt() ushr 4) and 0x0F
                    val headerLen: Int
                    val protocol: Int
                    if (version == 4) {
                        headerLen = (buffer[0].toInt() and 0x0F) * 4
                        if (headerLen < 20 || length < headerLen + 4) continue
                        protocol = buffer[9].toInt() and 0xFF
                    } else if (version == 6) {
                        headerLen = 40
                        if (length < headerLen + 4) continue
                        protocol = buffer[6].toInt() and 0xFF
                    } else {
                        continue
                    }

                    if (protocol == PacketInspector.PROTOCOL_UDP || protocol == PacketInspector.PROTOCOL_TCP) {
                        val dstPort = ((buffer[headerLen + 2].toInt() and 0xFF) shl 8) or
                            (buffer[headerLen + 3].toInt() and 0xFF)
                        when {
                            protocol == PacketInspector.PROTOCOL_UDP && dstPort == 443 ->
                                SuimonStateHolder.incrementQuicBlocked()
                            dstPort == 53 ->
                                SuimonStateHolder.incrementDnsBlocked()
                            dstPort == 853 ->
                                SuimonStateHolder.incrementDohDotBlocked()
                        }
                    }
                }
            } catch (e: Exception) {
                if (isActive && isTunnelActive) {
                    Log.d(TAG, "Per-app blackhole TUN loop ended: ${e.message}")
                }
            } finally {
                completionHandle?.dispose()
                reader.closePipeResources()
                Log.i(
                    TAG,
                    "Per-app blackhole TUN loop stopped (packets=${reader.packetsRead}, polls=${reader.pollWakeups}, zeroReads=${reader.zeroReadCount})",
                )
            }
        }
    }

    private fun startFullTunnelForwardingLoop(
        sessionScope: CoroutineScope,
        pfd: ParcelFileDescriptor,
        output: FileOutputStream,
        tcp: LocalTcpForwarder,
        udp: LocalUdpForwarder,
    ): Job {
        return sessionScope.launch(Dispatchers.IO) {
            val buffer = ByteArray(PACKET_BUFFER_SIZE)
            val rstScratchBuf = ByteArray(TcpResetBuilder.IPV6_RST_PACKET_LEN)
            val reader = BlockingTunReader(pfd)
            val completionHandle = coroutineContext[Job]?.invokeOnCompletion { reader.signalStop() }

            Log.i(TAG, "Full-tunnel TUN loop started (kernel Os.poll blocking)")
            try {
                while (isActive && isTunnelActive) {
                    val length = reader.readPacketBlocking(buffer)
                    if (length < 0) break
                    if (length < Ipv4PacketUtils.IPV4_HEADER_LEN) continue

                    val version = (buffer[0].toInt() ushr 4) and 0x0F
                    // Silently drop all IPv6 packets (version == 6) captured by ::/0 so cellular
                    // IPv6 traffic cannot bypass IPv4 filtering; Happy Eyeballs falls back to IPv4.
                    if (version == 6 || version != 4) continue

                    val ihl = (buffer[0].toInt() and 0x0F) * 4
                    if (ihl < Ipv4PacketUtils.IPV4_HEADER_LEN || length < ihl + 8) continue

                    val protocol = buffer[9].toInt() and 0xFF
                    if (protocol != Ipv4PacketUtils.PROTOCOL_TCP && protocol != Ipv4PacketUtils.PROTOCOL_UDP) {
                        continue
                    }

                    val srcPort = Ipv4PacketUtils.readUInt16(buffer, ihl)
                    val dstPort = Ipv4PacketUtils.readUInt16(buffer, ihl + 2)

                    val blockedPkgs = activeBlockedPackages
                    if (blockedPkgs.isNotEmpty() &&
                        uidResolver.isPacketFromBlockedApp(protocol, buffer, srcPort, dstPort, blockedPkgs)
                    ) {
                        if (protocol == Ipv4PacketUtils.PROTOCOL_UDP && dstPort == 53) {
                            SuimonStateHolder.incrementDnsBlocked()
                            val nxdomain = LocalDnsSinkhole.buildNxdomainResponse(buffer, length)
                            if (nxdomain != null) {
                                synchronized(tunWriteLock) { runCatching { output.write(nxdomain) } }
                            }
                        } else if (protocol == Ipv4PacketUtils.PROTOCOL_TCP) {
                            writeRateLimitedTcpReset(output, buffer, length, rstScratchBuf)
                        }
                        continue
                    }

                    val currentBlockedDomains = activeBlockedDomains
                    val inStandbyPassThrough = isStandbyPassThroughMode
                    if (inStandbyPassThrough) {
                        if (protocol == Ipv4PacketUtils.PROTOCOL_UDP && dstPort == 53) {
                            val parsed = DnsPacketCodec.parseIpv4UdpDnsQuery(buffer, length) ?: continue
                            val forwarder = activeDnsForwarder ?: continue
                            dispatchDnsQueryAsync(sessionScope, parsed, forwarder, output)
                        } else if (protocol == Ipv4PacketUtils.PROTOCOL_TCP) {
                            tcp.handleIpv4TcpPacket(buffer, length)
                        } else {
                            udp.handleIpv4UdpPacket(buffer, length)
                        }
                        continue
                    }

                    when (val verdict = PacketInspector.inspect(buffer, length, currentBlockedDomains, blockAllSni = false)) {
                        PacketInspector.Verdict.DropQuic -> {
                            SuimonStateHolder.incrementQuicBlocked()
                        }

                        is PacketInspector.Verdict.BlockDohOrDot -> {
                            SuimonStateHolder.incrementDohDotBlocked()
                            if (verdict.isTcp) {
                                writeRateLimitedTcpReset(output, buffer, length, rstScratchBuf)
                            }
                        }

                        PacketInspector.Verdict.BlockDnsTcp -> {
                            SuimonStateHolder.incrementDnsBlocked()
                            writeRateLimitedTcpReset(output, buffer, length, rstScratchBuf)
                        }

                        is PacketInspector.Verdict.BlockTlsSni -> {
                            SuimonStateHolder.incrementSniBlocked()
                            writeRateLimitedTcpReset(output, buffer, length, rstScratchBuf)
                        }

                        PacketInspector.Verdict.DnsUdpQuery -> {
                            val parsed = DnsPacketCodec.parseIpv4UdpDnsQuery(buffer, length) ?: continue
                            val isDohHost = PacketInspector.isDohProviderHostname(parsed.qname)
                            val isUserBlocked = DnsPacketCodec.isDomainBlocked(parsed.qname, currentBlockedDomains)
                            if (isDohHost || isUserBlocked) {
                                if (isDohHost) {
                                    SuimonStateHolder.incrementDohDotBlocked()
                                } else {
                                    SuimonStateHolder.incrementDnsBlocked()
                                }
                                val nxdomain = LocalDnsSinkhole.buildNxdomainResponse(buffer, length)
                                if (nxdomain != null) {
                                    synchronized(tunWriteLock) { runCatching { output.write(nxdomain) } }
                                }
                            } else {
                                val forwarder = activeDnsForwarder ?: continue
                                dispatchDnsQueryAsync(sessionScope, parsed, forwarder, output)
                            }
                        }

                        PacketInspector.Verdict.DropOther -> {
                            if (protocol == Ipv4PacketUtils.PROTOCOL_TCP) {
                                tcp.handleIpv4TcpPacket(buffer, length)
                            } else {
                                udp.handleIpv4UdpPacket(buffer, length)
                            }
                        }
                    }
                }
            } catch (e: Exception) {
                if (isActive && isTunnelActive) {
                    Log.d(TAG, "Full-tunnel forwarding loop ended: ${e.message}")
                }
            } finally {
                completionHandle?.dispose()
                reader.closePipeResources()
                Log.i(
                    TAG,
                    "Full-tunnel TUN loop stopped (packets=${reader.packetsRead}, polls=${reader.pollWakeups}, zeroReads=${reader.zeroReadCount})",
                )
            }
        }
    }

    private fun dispatchDnsQueryAsync(
        sessionScope: CoroutineScope,
        parsed: DnsPacketCodec.ParsedDnsQuery,
        forwarder: LocalDnsForwarder,
        output: FileOutputStream,
    ) {
        if (!sessionScope.isActive) return
        // Bounded backpressure: if 16 DNS queries are already in-flight, drop overflow cleanly
        if (!dnsBackpressureGate.tryAcquire()) return
        try {
            val job = sessionScope.launch(dnsDispatcher) {
                val upstreamReply = forwarder.forwardQuery(parsed.dnsPayload) ?: return@launch
                val responsePacket = DnsPacketCodec.buildIpv4UdpResponsePacket(parsed, upstreamReply)
                if (isTunnelActive && isActive) {
                    synchronized(tunWriteLock) { runCatching { output.write(responsePacket) } }
                }
            }
            job.invokeOnCompletion { dnsBackpressureGate.release() }
        } catch (t: Throwable) {
            dnsBackpressureGate.release()
            throw t
        }
    }

    private fun registerPhysicalNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        if (!defaultNetworkCallbackRegistered) {
            runCatching {
                cm.registerDefaultNetworkCallback(defaultNetworkCallback)
                defaultNetworkCallbackRegistered = true
            }
        }
        if (!physicalNetworkCallbackRegistered) {
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            runCatching {
                cm.registerNetworkCallback(request, physicalNetworkCallback)
                physicalNetworkCallbackRegistered = true
            }
        }
    }

    private fun unregisterPhysicalNetworkCallback() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        if (defaultNetworkCallbackRegistered) {
            runCatching { cm.unregisterNetworkCallback(defaultNetworkCallback) }
            defaultNetworkCallbackRegistered = false
        }
        if (physicalNetworkCallbackRegistered) {
            runCatching { cm.unregisterNetworkCallback(physicalNetworkCallback) }
            physicalNetworkCallbackRegistered = false
        }
        synchronized(physicalNetworksLock) {
            availablePhysicalNetworks.clear()
        }
    }

    private fun protectAndBindTcpSocket(socket: Socket): Boolean {
        val protected = protect(socket)
        if (!protected) return false
        val net = activePhysicalNetwork ?: findUnderlyingPhysicalNetwork().also { activePhysicalNetwork = it }
        net?.let { runCatching { it.bindSocket(socket) } }
        return true
    }

    private fun protectAndBindUdpSocket(socket: DatagramSocket): Boolean {
        val protected = protect(socket)
        if (!protected) return false
        val net = activePhysicalNetwork ?: findUnderlyingPhysicalNetwork().also { activePhysicalNetwork = it }
        net?.let { runCatching { it.bindSocket(socket) } }
        return true
    }

    private fun findUnderlyingPhysicalNetwork(): Network? {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return null

        // 1. Prefer the OS default activeNetwork directly when it is a physical (non-VPN) interface
        val active = cm.activeNetwork
        if (active != null && isUsablePhysicalCapabilities(cm.getNetworkCapabilities(active))) {
            return active
        }

        // 2. When activeNetwork is masked by our own VPN transport, pick deterministically from
        //    live non-VPN networks tracked by NetworkCallback (validated Wi-Fi > validated any > any).
        val snapshot = synchronized(physicalNetworksLock) { availablePhysicalNetworks.toList() }
        var fallbackAny: Network? = null
        var fallbackValidated: Network? = null
        for (net in snapshot) {
            val caps = cm.getNetworkCapabilities(net)
            if (!isUsablePhysicalCapabilities(caps)) continue
            val validated = caps!!.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            if (validated && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                return net
            }
            if (validated && fallbackValidated == null) {
                fallbackValidated = net
            }
            if (fallbackAny == null) {
                fallbackAny = net
            }
        }
        return fallbackValidated ?: fallbackAny
    }

    private fun registerScreenStateReceiver() {
        if (screenReceiverRegistered) return
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(screenStateReceiver, filter, RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("UnspecifiedRegisterReceiverFlag")
                registerReceiver(screenStateReceiver, filter)
            }
            screenReceiverRegistered = true
        }
    }

    private fun unregisterScreenStateReceiver() {
        if (!screenReceiverRegistered) return
        runCatching { unregisterReceiver(screenStateReceiver) }
        screenReceiverRegistered = false
    }

    private fun writeRateLimitedTcpReset(
        output: FileOutputStream,
        buffer: ByteArray,
        length: Int,
        outScratchBuf: ByteArray,
    ) {
        if (!rstRateLimiter.allowPacket(buffer, length)) return
        val rstLen = TcpResetBuilder.buildTcpResetInto(buffer, length, outScratchBuf)
        if (rstLen <= 0) return
        synchronized(tunWriteLock) {
            runCatching { output.write(outScratchBuf, 0, rstLen) }
        }
    }

    private fun promoteToForeground(
        title: String,
        body: String,
        language: AppLanguage,
    ) {
        val notification = SuimonNotifications.buildForegroundNotification(
            context = this,
            title = title,
            body = body,
            language = language,
        )
        val serviceType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(
            this,
            SuimonNotifications.NOTIFICATION_ID_VPN,
            notification,
            serviceType,
        )
    }

    companion object {
        private const val TAG = "SuimonVpnService"
        private const val LOCAL_IPV4_ADDRESS = "10.215.173.1"
        private const val LOCAL_DNS_SINKHOLE = "10.215.173.2"
        private const val LOCAL_IPV6_ADDRESS = "fd00:215:173::1"
        private const val TUN_MTU = 1500
        private const val PACKET_BUFFER_SIZE = 32_767
        private const val LOCKDOWN_NUDGE_INTERVAL_MS = 8_000L
        private const val COMPLIANT_MONITOR_INTERVAL_MS = 15_000L
        private const val MAX_INFLIGHT_DNS_QUERIES = 16

        const val ACTION_START = "io.github.mizulabs.suimon.vpn.ACTION_START"
        const val ACTION_RELOAD_CONFIG = "io.github.mizulabs.suimon.vpn.ACTION_RELOAD_CONFIG"
        const val ACTION_RECONNECT = "io.github.mizulabs.suimon.vpn.ACTION_RECONNECT"
        const val ACTION_STOP_AUTHORIZED = "io.github.mizulabs.suimon.vpn.ACTION_STOP_AUTHORIZED"
        const val ACTION_STOP_FULL_DEACTIVATE = "io.github.mizulabs.suimon.vpn.ACTION_STOP_FULL_DEACTIVATE"
        const val EXTRA_RECONNECT_ATTEMPT = "extra_reconnect_attempt"

        @Volatile
        private var liveServiceRef: SuimonVpnService? = null

        @Volatile
        var isTunnelActive: Boolean = false
            private set

        @Volatile
        var isReloadingConfig: Boolean = false
            private set

        fun refreshSystemVpnFlagsNow() {
            val svc = liveServiceRef ?: return
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                runCatching {
                    SuimonStateHolder.updateSystemVpnFlags(
                        isAlwaysOn = svc.isAlwaysOn,
                        isLockdown = svc.isLockdownEnabled,
                    )
                }
            }
        }
    }
}
