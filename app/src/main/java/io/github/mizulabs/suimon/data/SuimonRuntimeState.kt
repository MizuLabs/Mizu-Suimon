package io.github.mizulabs.suimon.data

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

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

    fun incrementQuicBlocked() {
        _runtimeState.update { current ->
            current.copy(metrics = current.metrics.copy(blockedQuicCount = current.metrics.blockedQuicCount + 1))
        }
    }

    fun incrementDohDotBlocked() {
        _runtimeState.update { current ->
            current.copy(metrics = current.metrics.copy(blockedDohDotCount = current.metrics.blockedDohDotCount + 1))
        }
    }

    fun incrementSniBlocked() {
        _runtimeState.update { current ->
            current.copy(metrics = current.metrics.copy(blockedSniCount = current.metrics.blockedSniCount + 1))
        }
    }

    fun incrementDnsBlocked() {
        _runtimeState.update { current ->
            current.copy(metrics = current.metrics.copy(blockedDnsCount = current.metrics.blockedDnsCount + 1))
        }
    }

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
