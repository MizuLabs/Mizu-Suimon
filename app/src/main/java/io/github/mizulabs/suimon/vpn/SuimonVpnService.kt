package io.github.mizulabs.suimon.vpn

import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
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
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket
import java.net.Socket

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
    private val tunnelMutex = Mutex()
    private val tunWriteLock = Any()

    private lateinit var preferencesRepository: SuimonPreferencesRepository
    private lateinit var uidResolver: UidResolver

    private var vpnInterface: ParcelFileDescriptor? = null
    private var packetLoopJob: Job? = null
    private var complianceMonitorJob: Job? = null
    private var tcpForwarder: LocalTcpForwarder? = null
    private var udpForwarder: LocalUdpForwarder? = null

    @Volatile
    private var activePhysicalNetwork: Network? = null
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

    private val physicalNetworkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            Log.i(TAG, "Physical network available: $network")
            activePhysicalNetwork = network
            if (isTunnelActive) {
                runCatching { setUnderlyingNetworks(arrayOf(network)) }
                activeDnsForwarder?.clearCache()
            }
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            if (networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            ) {
                if (activePhysicalNetwork != network) {
                    activePhysicalNetwork = network
                    if (isTunnelActive) {
                        runCatching { setUnderlyingNetworks(arrayOf(network)) }
                    }
                }
            }
        }

        override fun onLost(network: Network) {
            if (activePhysicalNetwork == network) {
                Log.w(TAG, "Physical network lost: $network")
                val fallback = findUnderlyingPhysicalNetwork()
                activePhysicalNetwork = fallback
                if (isTunnelActive) {
                    runCatching {
                        setUnderlyingNetworks(fallback?.let { arrayOf(it) })
                    }
                }
            }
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
                    startComplianceMonitor()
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
                // Keep lightweight compliance monitor running so Always-On & Lockdown toggle
                // changes made in Android Settings while in Standby are detected immediately!
                startComplianceMonitor()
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
        )
        uidResolver.clearCache()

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

        swapInterfaceAndStartLoop(newInterface) { pfd ->
            startPerAppInspectionLoop(pfd)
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
            .addAddress(LOCAL_IPV4_ADDRESS, 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer(LOCAL_DNS_SINKHOLE)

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
        val output = FileOutputStream(newInterface.fileDescriptor)
        val tunWriter: (ByteArray) -> Unit = { bytes ->
            if (isTunnelActive) {
                synchronized(tunWriteLock) {
                    runCatching { output.write(bytes) }
                }
            }
        }

        hotSwapRuntimeConfigLocked(prefs, lockdownEnabled, standbyPassThrough)

        val newTcpForwarder = LocalTcpForwarder(
            scope = serviceScope,
            protectSocket = { socket -> protectAndBindTcpSocket(socket) },
            writeToTun = tunWriter,
            isFilterActiveProvider = { !isStandbyPassThroughMode },
            blockedDomainsProvider = { activeBlockedDomains },
            onSniBlocked = { SuimonStateHolder.incrementSniBlocked() },
            onDohBlocked = { SuimonStateHolder.incrementDohDotBlocked() },
        )
        val newUdpForwarder = LocalUdpForwarder(
            scope = serviceScope,
            protectSocket = { socket -> protectAndBindUdpSocket(socket) },
            writeToTun = tunWriter,
        )

        tcpForwarder?.closeAll()
        udpForwarder?.closeAll()
        tcpForwarder = newTcpForwarder
        udpForwarder = newUdpForwarder
        runningTunnelKind = TunnelKind.FULL_TUNNEL

        swapInterfaceAndStartLoop(newInterface) { pfd ->
            startFullTunnelForwardingLoop(
                pfd = pfd,
                output = output,
                tcp = newTcpForwarder,
                udp = newUdpForwarder,
            )
        }

        return buildTunnelResult(prefs, lockdownEnabled, standbyPassThrough)
    }

    private fun startComplianceMonitor() {
        complianceMonitorJob?.cancel()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return
        complianceMonitorJob = serviceScope.launch(Dispatchers.IO) {
            var lastNudgeAtMs = 0L
            while (isActive && isTunnelActive) {
                // Self-heal check: if TUN read loop died unexpectedly after long idle/doze, reload!
                if (packetLoopJob?.isActive != true) {
                    Log.w(TAG, "TUN packet loop stopped unexpectedly; triggering tunnel recovery")
                    VpnController.reloadConfigIfActive(applicationContext)
                    break
                }

                // Refresh physical network reference in case Android silently rotated underlying network
                val freshPhys = findUnderlyingPhysicalNetwork()
                if (freshPhys != null && freshPhys != activePhysicalNetwork) {
                    activePhysicalNetwork = freshPhys
                    runCatching { setUnderlyingNetworks(arrayOf(freshPhys)) }
                    activeDnsForwarder?.clearCache()
                }

                val alwaysOn = isAlwaysOn
                val lockdown = isLockdownEnabled
                SuimonStateHolder.updateSystemVpnFlags(alwaysOn, lockdown)

                if (!isStandbyPassThroughMode && requireLockdownEnforcementFlag && (!alwaysOn || !lockdown)) {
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
                } else {
                    SuimonNotifications.cancelLockdownAlert(applicationContext)
                }

                delay(2_500L)
            }
        }
    }

    private fun stopComplianceMonitor() {
        complianceMonitorJob?.cancel()
        complianceMonitorJob = null
    }

    private fun swapInterfaceAndStartLoop(
        newInterface: ParcelFileDescriptor,
        loopStarter: (ParcelFileDescriptor) -> Job,
    ) {
        packetLoopJob?.cancel()
        runCatching { vpnInterface?.close() }
        vpnInterface = newInterface
        isTunnelActive = true
        packetLoopJob = loopStarter(newInterface)
    }

    private fun teardownTunnelLocked() {
        isTunnelActive = false
        runningTunnelKind = null
        stopComplianceMonitor()
        packetLoopJob?.cancel()
        packetLoopJob = null
        tcpForwarder?.closeAll()
        tcpForwarder = null
        udpForwarder?.closeAll()
        udpForwarder = null
        activeDnsForwarder?.close()
        activeDnsForwarder = null
        runCatching { vpnInterface?.close() }
        vpnInterface = null
    }

    private fun startPerAppInspectionLoop(pfd: ParcelFileDescriptor): Job {
        return serviceScope.launch(Dispatchers.IO) {
            val input = FileInputStream(pfd.fileDescriptor)
            val output = FileOutputStream(pfd.fileDescriptor)
            val buffer = ByteArray(PACKET_BUFFER_SIZE)

            try {
                while (isActive && isTunnelActive) {
                    val length = input.read(buffer)
                    if (length < 0) break
                    if (length == 0) continue

                    when (val verdict = PacketInspector.inspect(buffer, length, activeBlockedDomains, blockAllSni = true)) {
                        PacketInspector.Verdict.DropQuic -> {
                            SuimonStateHolder.incrementQuicBlocked()
                        }

                        is PacketInspector.Verdict.BlockDohOrDot -> {
                            SuimonStateHolder.incrementDohDotBlocked()
                            if (verdict.isTcp) {
                                writeTcpResetIfValid(output, buffer, length)
                            }
                        }

                        PacketInspector.Verdict.DnsUdpQuery -> {
                            SuimonStateHolder.incrementDnsBlocked()
                            val nxdomain = LocalDnsSinkhole.buildNxdomainResponse(buffer, length)
                            if (nxdomain != null) {
                                synchronized(tunWriteLock) { runCatching { output.write(nxdomain) } }
                            }
                        }

                        PacketInspector.Verdict.BlockDnsTcp -> {
                            SuimonStateHolder.incrementDnsBlocked()
                            writeTcpResetIfValid(output, buffer, length)
                        }

                        is PacketInspector.Verdict.BlockTlsSni -> {
                            SuimonStateHolder.incrementSniBlocked()
                            writeTcpResetIfValid(output, buffer, length)
                        }

                        PacketInspector.Verdict.DropOther -> {
                            writeTcpResetIfValid(output, buffer, length)
                        }
                    }
                }
            } catch (e: Exception) {
                if (isActive && isTunnelActive) {
                    Log.d(TAG, "Per-app TUN inspection loop ended: ${e.message}")
                }
            }
        }
    }

    private fun startFullTunnelForwardingLoop(
        pfd: ParcelFileDescriptor,
        output: FileOutputStream,
        tcp: LocalTcpForwarder,
        udp: LocalUdpForwarder,
    ): Job {
        return serviceScope.launch(Dispatchers.IO) {
            val input = FileInputStream(pfd.fileDescriptor)
            val buffer = ByteArray(PACKET_BUFFER_SIZE)

            try {
                while (isActive && isTunnelActive) {
                    val length = input.read(buffer)
                    if (length < 0) break
                    if (length < Ipv4PacketUtils.IPV4_HEADER_LEN) continue

                    val version = (buffer[0].toInt() ushr 4) and 0x0F
                    if (version != 4) continue

                    val ihl = (buffer[0].toInt() and 0x0F) * 4
                    if (ihl < Ipv4PacketUtils.IPV4_HEADER_LEN || length < ihl + 8) continue

                    val protocol = buffer[9].toInt() and 0xFF
                    if (protocol != Ipv4PacketUtils.PROTOCOL_TCP && protocol != Ipv4PacketUtils.PROTOCOL_UDP) {
                        continue
                    }

                    val srcPort = Ipv4PacketUtils.readUInt16(buffer, ihl)
                    val dstPort = Ipv4PacketUtils.readUInt16(buffer, ihl + 2)
                    val srcIp = buffer.copyOfRange(12, 16)
                    val dstIp = buffer.copyOfRange(16, 20)

                    val blockedPkgs = activeBlockedPackages
                    if (blockedPkgs.isNotEmpty() &&
                        uidResolver.isPacketFromBlockedApp(protocol, srcIp, srcPort, dstIp, dstPort, blockedPkgs)
                    ) {
                        if (protocol == Ipv4PacketUtils.PROTOCOL_UDP && dstPort == 53) {
                            SuimonStateHolder.incrementDnsBlocked()
                            val nxdomain = LocalDnsSinkhole.buildNxdomainResponse(buffer, length)
                            if (nxdomain != null) {
                                synchronized(tunWriteLock) { runCatching { output.write(nxdomain) } }
                            }
                        } else if (protocol == Ipv4PacketUtils.PROTOCOL_TCP) {
                            writeTcpResetIfValid(output, buffer, length)
                        }
                        continue
                    }

                    val currentBlockedDomains = activeBlockedDomains
                    val inStandbyPassThrough = isStandbyPassThroughMode
                    if (inStandbyPassThrough) {
                        if (protocol == Ipv4PacketUtils.PROTOCOL_UDP && dstPort == 53) {
                            val parsed = DnsPacketCodec.parseIpv4UdpDnsQuery(buffer, length) ?: continue
                            val forwarder = activeDnsForwarder ?: continue
                            launch(Dispatchers.IO) {
                                val upstreamReply = forwarder.forwardQuery(parsed.dnsPayload) ?: return@launch
                                val responsePacket = DnsPacketCodec.buildIpv4UdpResponsePacket(parsed, upstreamReply)
                                if (isTunnelActive) {
                                    synchronized(tunWriteLock) { runCatching { output.write(responsePacket) } }
                                }
                            }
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
                                writeTcpResetIfValid(output, buffer, length)
                            }
                        }

                        PacketInspector.Verdict.BlockDnsTcp -> {
                            SuimonStateHolder.incrementDnsBlocked()
                            writeTcpResetIfValid(output, buffer, length)
                        }

                        is PacketInspector.Verdict.BlockTlsSni -> {
                            SuimonStateHolder.incrementSniBlocked()
                            writeTcpResetIfValid(output, buffer, length)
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
                                launch(Dispatchers.IO) {
                                    val upstreamReply = forwarder.forwardQuery(parsed.dnsPayload) ?: return@launch
                                    val responsePacket = DnsPacketCodec.buildIpv4UdpResponsePacket(parsed, upstreamReply)
                                    if (isTunnelActive) {
                                        synchronized(tunWriteLock) { runCatching { output.write(responsePacket) } }
                                    }
                                }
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
            }
        }
    }

    private fun registerPhysicalNetworkCallback() {
        if (physicalNetworkCallbackRegistered) return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching {
            cm.registerNetworkCallback(request, physicalNetworkCallback)
            physicalNetworkCallbackRegistered = true
        }
    }

    private fun unregisterPhysicalNetworkCallback() {
        if (!physicalNetworkCallbackRegistered) return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        runCatching { cm.unregisterNetworkCallback(physicalNetworkCallback) }
        physicalNetworkCallbackRegistered = false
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

    @Suppress("DEPRECATION")
    private fun findUnderlyingPhysicalNetwork(): Network? {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return null
        return cm.allNetworks.firstOrNull { net ->
            val caps = cm.getNetworkCapabilities(net) ?: return@firstOrNull false
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        }
    }

    private fun writeTcpResetIfValid(output: FileOutputStream, buffer: ByteArray, length: Int) {
        val rst = TcpResetBuilder.buildTcpReset(buffer, length) ?: return
        synchronized(tunWriteLock) {
            runCatching { output.write(rst) }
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
