package io.github.mizulabs.suimon.data

import android.os.SystemClock
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.util.concurrent.atomic.AtomicLong

enum class GateStatus {
    STANDBY,
    ACTIVE,
    RECONNECTING,
    NEEDS_PERMISSION,
}

data class FirewallMetrics(
    val blockedQuicCount: Long = 0L,
    val blockedDohDotCount: Long = 0L,
    val blockedSniCount: Long = 0L,
    val blockedDnsCount: Long = 0L,
)

data class VpnRuntimeSnapshot(
    val status: GateStatus = GateStatus.STANDBY,
    val activeBlockedCount: Int = 0,
    val reconnectAttempt: Int = 0,
    val statusNote: String? = null,
    val isAlwaysOnActive: Boolean = false,
    val isLockdownActive: Boolean = false,
    val isStandbyPassThrough: Boolean = false,
    val metrics: FirewallMetrics = FirewallMetrics(),
)

object SuimonStateHolder {
    private val _runtimeState = MutableStateFlow(VpnRuntimeSnapshot())
    val runtimeState: StateFlow<VpnRuntimeSnapshot> = _runtimeState.asStateFlow()

    @Volatile
    var authorizedStopInProgress: Boolean = false

    @Volatile
    var currentLanguage: AppLanguage = AppLanguage.systemDefault()

    @Volatile
    var settingsGraceUntilMs: Long = 0L

    fun grantSettingsGraceWindow(durationMs: Long = 15_000L) {
        settingsGraceUntilMs = System.currentTimeMillis() + durationMs
    }

    fun isWithinSettingsGraceWindow(nowMs: Long = System.currentTimeMillis()): Boolean {
        return nowMs < settingsGraceUntilMs
    }

    fun update(transform: (VpnRuntimeSnapshot) -> VpnRuntimeSnapshot) {
        _runtimeState.update(transform)
    }

    fun setActive(
        blockedCount: Int,
        isAlwaysOn: Boolean = false,
        isLockdown: Boolean = false,
    ) {
        authorizedStopInProgress = false
        _runtimeState.update { current ->
            current.copy(
                status = GateStatus.ACTIVE,
                activeBlockedCount = blockedCount,
                reconnectAttempt = 0,
                statusNote = null,
                isAlwaysOnActive = isAlwaysOn,
                isLockdownActive = isLockdown,
                isStandbyPassThrough = false,
            )
        }
    }

    fun setStandbyPassThrough(
        isAlwaysOn: Boolean,
        isLockdown: Boolean,
        note: String? = null,
    ) {
        authorizedStopInProgress = false
        _runtimeState.update { current ->
            current.copy(
                status = GateStatus.STANDBY,
                activeBlockedCount = 0,
                reconnectAttempt = 0,
                statusNote = note,
                isAlwaysOnActive = isAlwaysOn,
                isLockdownActive = isLockdown,
                isStandbyPassThrough = true,
            )
        }
    }

    fun updateSystemVpnFlags(isAlwaysOn: Boolean, isLockdown: Boolean) {
        _runtimeState.update { current ->
            if (current.isAlwaysOnActive == isAlwaysOn && current.isLockdownActive == isLockdown) {
                current
            } else {
                current.copy(
                    isAlwaysOnActive = isAlwaysOn,
                    isLockdownActive = isLockdown,
                )
            }
        }
    }

    private val quicBlockedCount = AtomicLong(0L)
    private val dohDotBlockedCount = AtomicLong(0L)
    private val sniBlockedCount = AtomicLong(0L)
    private val dnsBlockedCount = AtomicLong(0L)
    private val lastMetricsPublishMs = AtomicLong(0L)

    fun incrementQuicBlocked() {
        quicBlockedCount.incrementAndGet()
        publishMetricsThrottled()
    }

    fun incrementDohDotBlocked() {
        dohDotBlockedCount.incrementAndGet()
        publishMetricsThrottled()
    }

    fun incrementSniBlocked() {
        sniBlockedCount.incrementAndGet()
        publishMetricsThrottled()
    }

    fun incrementDnsBlocked() {
        dnsBlockedCount.incrementAndGet()
        publishMetricsThrottled()
    }

    fun flushMetricsNow() {
        val snapshot = FirewallMetrics(
            blockedQuicCount = quicBlockedCount.get(),
            blockedDohDotCount = dohDotBlockedCount.get(),
            blockedSniCount = sniBlockedCount.get(),
            blockedDnsCount = dnsBlockedCount.get(),
        )
        _runtimeState.update { current ->
            if (current.metrics == snapshot) current else current.copy(metrics = snapshot)
        }
    }

    private fun publishMetricsThrottled() {
        val now = runCatching { SystemClock.elapsedRealtime() }.getOrElse { System.currentTimeMillis() }
        val prev = lastMetricsPublishMs.get()
        if (now - prev < METRICS_PUBLISH_INTERVAL_MS) return
        if (!lastMetricsPublishMs.compareAndSet(prev, now)) return
        flushMetricsNow()
    }

    private const val METRICS_PUBLISH_INTERVAL_MS = 1_000L

    fun setReconnecting(attempt: Int, note: String? = null) {
        _runtimeState.update { current ->
            current.copy(
                status = GateStatus.RECONNECTING,
                reconnectAttempt = attempt,
                statusNote = note,
            )
        }
    }

    fun setNeedsPermission(note: String? = null) {
        _runtimeState.update { current ->
            current.copy(
                status = GateStatus.NEEDS_PERMISSION,
                statusNote = note,
                isAlwaysOnActive = false,
                isLockdownActive = false,
                isStandbyPassThrough = false,
            )
        }
    }

    fun setStandby(note: String? = null) {
        quicBlockedCount.set(0L)
        dohDotBlockedCount.set(0L)
        sniBlockedCount.set(0L)
        dnsBlockedCount.set(0L)
        lastMetricsPublishMs.set(0L)
        _runtimeState.value = VpnRuntimeSnapshot(
            status = GateStatus.STANDBY,
            activeBlockedCount = 0,
            reconnectAttempt = 0,
            statusNote = note,
            isAlwaysOnActive = false,
            isLockdownActive = false,
            isStandbyPassThrough = false,
            metrics = FirewallMetrics(),
        )
    }
}
