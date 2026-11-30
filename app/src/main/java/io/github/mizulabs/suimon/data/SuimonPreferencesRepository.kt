package io.github.mizulabs.suimon.data

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import java.io.IOException

private val Context.suimonDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "suimon_preferences",
)

class SuimonPreferencesRepository(
    private val context: Context,
) {
    private object Keys {
        val FIREWALL_MODE = stringPreferencesKey("firewall_mode")
        val BLOCKED_PACKAGES = stringSetPreferencesKey("blocked_packages")
        val DNS_PRESET = stringPreferencesKey("dns_preset")
        val CUSTOM_DNS_PRIMARY = stringPreferencesKey("custom_dns_primary")
        val CUSTOM_DNS_SECONDARY = stringPreferencesKey("custom_dns_secondary")
        val BLOCKED_DOMAINS = stringSetPreferencesKey("blocked_domains")
        val SCHEDULE_ENABLED = booleanPreferencesKey("schedule_enabled")
        val START_HOUR = intPreferencesKey("start_hour")
        val START_MINUTE = intPreferencesKey("start_minute")
        val END_HOUR = intPreferencesKey("end_hour")
        val END_MINUTE = intPreferencesKey("end_minute")
        val MANUAL_FOCUS_ACTIVE = booleanPreferencesKey("manual_focus_active")
        val OVERRIDE_BYPASS_UNTIL = longPreferencesKey("override_bypass_until")
        val REQUIRE_LOCKDOWN_ENFORCEMENT = booleanPreferencesKey("require_lockdown_enforcement")
        val CUSTOM_DEACTIVATION_PHRASE = stringPreferencesKey("custom_deactivation_phrase")
        val APP_LANGUAGE = stringPreferencesKey("app_language")
    }

    val preferencesFlow: Flow<SuimonPreferences> = context.suimonDataStore.data
        .catch { exception ->
            if (exception is IOException) {
                emit(emptyPreferences())
            } else {
                throw exception
            }
        }
        .map { prefs -> prefs.toSuimonPreferences() }

    suspend fun getSnapshot(): SuimonPreferences = preferencesFlow.first()

    suspend fun setFirewallMode(mode: FirewallMode) {
        context.suimonDataStore.edit { prefs ->
            prefs[Keys.FIREWALL_MODE] = mode.name
        }
    }

    suspend fun setDnsPreset(preset: DnsPreset) {
        context.suimonDataStore.edit { prefs ->
            prefs[Keys.DNS_PRESET] = preset.name
            if (preset != DnsPreset.CUSTOM) {
                prefs[Keys.CUSTOM_DNS_PRIMARY] = preset.primaryIp
                prefs[Keys.CUSTOM_DNS_SECONDARY] = preset.secondaryIp
            }
        }
    }

    suspend fun setCustomDns(primary: String, secondary: String) {
        context.suimonDataStore.edit { prefs ->
            prefs[Keys.DNS_PRESET] = DnsPreset.CUSTOM.name
            prefs[Keys.CUSTOM_DNS_PRIMARY] = primary.trim()
            prefs[Keys.CUSTOM_DNS_SECONDARY] = secondary.trim()
        }
    }

    suspend fun addBlockedDomain(rawDomain: String): Boolean {
        val normalized = SuimonPreferences.normalizeDomain(rawDomain)
        if (normalized.isEmpty() || !normalized.contains('.')) return false
        context.suimonDataStore.edit { prefs ->
            val current = prefs[Keys.BLOCKED_DOMAINS]?.toMutableSet() ?: mutableSetOf()
            current.add(normalized)
            prefs[Keys.BLOCKED_DOMAINS] = current
        }
        return true
    }

    suspend fun removeBlockedDomain(domain: String) {
        context.suimonDataStore.edit { prefs ->
            val current = prefs[Keys.BLOCKED_DOMAINS]?.toMutableSet() ?: mutableSetOf()
            current.remove(domain)
            prefs[Keys.BLOCKED_DOMAINS] = current
        }
    }

    suspend fun setPackageBlocked(packageName: String, blocked: Boolean) {
        context.suimonDataStore.edit { prefs ->
            val current = prefs[Keys.BLOCKED_PACKAGES]?.toMutableSet() ?: mutableSetOf()
            if (blocked) {
                current.add(packageName)
            } else {
                current.remove(packageName)
            }
            prefs[Keys.BLOCKED_PACKAGES] = current
        }
    }

    suspend fun setScheduleEnabled(enabled: Boolean) {
        context.suimonDataStore.edit { prefs ->
            prefs[Keys.SCHEDULE_ENABLED] = enabled
            if (enabled) {
                prefs[Keys.OVERRIDE_BYPASS_UNTIL] = 0L
            }
        }
    }

    suspend fun setScheduleTimes(
        startHour: Int,
        startMinute: Int,
        endHour: Int,
        endMinute: Int,
    ) {
        context.suimonDataStore.edit { prefs ->
            prefs[Keys.START_HOUR] = startHour.coerceIn(0, 23)
            prefs[Keys.START_MINUTE] = startMinute.coerceIn(0, 59)
            prefs[Keys.END_HOUR] = endHour.coerceIn(0, 23)
            prefs[Keys.END_MINUTE] = endMinute.coerceIn(0, 59)
            prefs[Keys.OVERRIDE_BYPASS_UNTIL] = 0L
        }
    }

    suspend fun setRequireLockdownEnforcement(enabled: Boolean) {
        context.suimonDataStore.edit { prefs ->
            prefs[Keys.REQUIRE_LOCKDOWN_ENFORCEMENT] = enabled
        }
    }

    suspend fun setCustomDeactivationPhrase(phrase: String) {
        context.suimonDataStore.edit { prefs ->
            prefs[Keys.CUSTOM_DEACTIVATION_PHRASE] = phrase.trim()
        }
    }

    suspend fun setAppLanguage(language: AppLanguage) {
        context.suimonDataStore.edit { prefs ->
            prefs[Keys.APP_LANGUAGE] = language.name
        }
    }

    suspend fun activateManualOrResumeSchedule(isWithinScheduleWindow: Boolean) {
        context.suimonDataStore.edit { prefs ->
            prefs[Keys.OVERRIDE_BYPASS_UNTIL] = 0L
            if (!isWithinScheduleWindow || !(prefs[Keys.SCHEDULE_ENABLED] ?: true)) {
                prefs[Keys.MANUAL_FOCUS_ACTIVE] = true
            }
        }
    }

    suspend fun recordAuthorizedStop(
        isWithinScheduleWindow: Boolean,
        currentWindowEndMillis: Long,
    ) {
        context.suimonDataStore.edit { prefs ->
            prefs[Keys.MANUAL_FOCUS_ACTIVE] = false
            prefs[Keys.OVERRIDE_BYPASS_UNTIL] = if (isWithinScheduleWindow) {
                currentWindowEndMillis
            } else {
                0L
            }
        }
    }

    suspend fun clearExpiredOverride(nowMillis: Long) {
        context.suimonDataStore.edit { prefs ->
            val until = prefs[Keys.OVERRIDE_BYPASS_UNTIL] ?: 0L
            if (until in 1L..nowMillis) {
                prefs[Keys.OVERRIDE_BYPASS_UNTIL] = 0L
            }
        }
    }

    private fun Preferences.toSuimonPreferences(): SuimonPreferences {
        val mode = this[Keys.FIREWALL_MODE]?.let { name ->
            runCatching { FirewallMode.valueOf(name) }.getOrNull()
        } ?: FirewallMode.PER_APP_BLOCK

        // Automatically migrates removed ADGUARD_DEFAULT to ADGUARD_FAMILY
        val preset = this[Keys.DNS_PRESET]?.let { name ->
            runCatching { DnsPreset.valueOf(name) }.getOrNull()
        } ?: DnsPreset.ADGUARD_FAMILY

        val language = this[Keys.APP_LANGUAGE]?.let { name ->
            runCatching { AppLanguage.valueOf(name) }.getOrNull()
        } ?: AppLanguage.systemDefault()
        SuimonStateHolder.currentLanguage = language

        return SuimonPreferences(
            firewallMode = mode,
            blockedPackages = this[Keys.BLOCKED_PACKAGES] ?: emptySet(),
            dnsPreset = preset,
            customDnsPrimary = this[Keys.CUSTOM_DNS_PRIMARY] ?: DnsPreset.ADGUARD_FAMILY.primaryIp,
            customDnsSecondary = this[Keys.CUSTOM_DNS_SECONDARY] ?: DnsPreset.ADGUARD_FAMILY.secondaryIp,
            blockedDomains = this[Keys.BLOCKED_DOMAINS] ?: emptySet(),
            scheduleEnabled = this[Keys.SCHEDULE_ENABLED] ?: true,
            startHour = this[Keys.START_HOUR] ?: SuimonPreferences.DEFAULT_START_HOUR,
            startMinute = this[Keys.START_MINUTE] ?: SuimonPreferences.DEFAULT_START_MINUTE,
            endHour = this[Keys.END_HOUR] ?: SuimonPreferences.DEFAULT_END_HOUR,
            endMinute = this[Keys.END_MINUTE] ?: SuimonPreferences.DEFAULT_END_MINUTE,
            manualFocusActive = this[Keys.MANUAL_FOCUS_ACTIVE] ?: false,
            overrideBypassUntilEpochMillis = this[Keys.OVERRIDE_BYPASS_UNTIL] ?: 0L,
            requireLockdownEnforcement = this[Keys.REQUIRE_LOCKDOWN_ENFORCEMENT] ?: true,
            customDeactivationPhrase = this[Keys.CUSTOM_DEACTIVATION_PHRASE] ?: "",
            appLanguage = language,
        )
    }
}
