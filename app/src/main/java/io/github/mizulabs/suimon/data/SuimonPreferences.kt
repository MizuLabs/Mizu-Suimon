package io.github.mizulabs.suimon.data

import java.util.Locale

enum class AppLanguage(val code: String, val label: String) {
    ID("id", "Bahasa Indonesia"),
    EN("en", "English");

    companion object {
        fun systemDefault(): AppLanguage {
            val lang = Locale.getDefault().language.lowercase()
            return if (lang == "id" || lang == "in") ID else EN
        }
    }
}

enum class FirewallMode(val title: String, val shortDescription: String) {
    PER_APP_BLOCK(
        title = "Per-App Firewall",
        shortDescription = "Putus total internet khusus aplikasi terpilih",
    ),
    FORCE_DNS(
        title = "Force Custom DNS",
        shortDescription = "Arahkan semua DNS ke Family DNS / Custom + blokir domain",
    ),
}

enum class DnsPreset(
    val displayName: String,
    val primaryIp: String,
    val secondaryIp: String,
    val dohHost: String,
    val dohPath: String,
) {
    ADGUARD_FAMILY(
        displayName = "AdGuard Family",
        primaryIp = "94.140.14.15",
        secondaryIp = "94.140.15.16",
        dohHost = "family.adguard-dns.com",
        dohPath = "/dns-query",
    ),
    CLOUDFLARE_FAMILY(
        displayName = "Cloudflare Family",
        primaryIp = "1.1.1.3",
        secondaryIp = "1.0.0.3",
        dohHost = "family.cloudflare-dns.com",
        dohPath = "/dns-query",
    ),
    CLEANBROWSING_FAMILY(
        displayName = "CleanBrowsing Family",
        primaryIp = "185.228.168.168",
        secondaryIp = "185.228.169.168",
        dohHost = "doh.cleanbrowsing.org",
        dohPath = "/doh/family-filter/",
    ),
    CUSTOM(
        displayName = "Custom IPv4 DNS",
        primaryIp = "",
        secondaryIp = "",
        dohHost = "",
        dohPath = "/dns-query",
    ),
}

data class SuimonPreferences(
    val firewallMode: FirewallMode = FirewallMode.PER_APP_BLOCK,
    val blockedPackages: Set<String> = emptySet(),
    val dnsPreset: DnsPreset = DnsPreset.ADGUARD_FAMILY,
    val customDnsPrimary: String = DnsPreset.ADGUARD_FAMILY.primaryIp,
    val customDnsSecondary: String = DnsPreset.ADGUARD_FAMILY.secondaryIp,
    val blockedDomains: Set<String> = emptySet(),
    val scheduleEnabled: Boolean = true,
    val startHour: Int = DEFAULT_START_HOUR,
    val startMinute: Int = DEFAULT_START_MINUTE,
    val endHour: Int = DEFAULT_END_HOUR,
    val endMinute: Int = DEFAULT_END_MINUTE,
    val manualFocusActive: Boolean = false,
    val overrideBypassUntilEpochMillis: Long = 0L,
    val requireLockdownEnforcement: Boolean = true,
    val customDeactivationPhrase: String = "",
    val appLanguage: AppLanguage = AppLanguage.systemDefault(),
) {
    val effectivePrimaryDns: String
        get() = if (dnsPreset == DnsPreset.CUSTOM) {
            customDnsPrimary.ifBlank { DnsPreset.ADGUARD_FAMILY.primaryIp }
        } else {
            dnsPreset.primaryIp
        }

    val effectiveSecondaryDns: String
        get() = if (dnsPreset == DnsPreset.CUSTOM) {
            customDnsSecondary
        } else {
            dnsPreset.secondaryIp
        }

    fun effectiveDeactivationPhrase(): String {
        val custom = customDeactivationPhrase.trim()
        if (custom.length >= MIN_CUSTOM_PHRASE_LENGTH) return custom
        return when (appLanguage) {
            AppLanguage.ID -> DEFAULT_PHRASE_ID
            AppLanguage.EN -> DEFAULT_PHRASE_EN
        }
    }

    companion object {
        const val DEFAULT_START_HOUR = 19
        const val DEFAULT_START_MINUTE = 0
        const val DEFAULT_END_HOUR = 6
        const val DEFAULT_END_MINUTE = 0
        const val MIN_CUSTOM_PHRASE_LENGTH = 50

        const val DEFAULT_PHRASE_ID =
            "SAYA SADAR PENUH MEMBUKA GERBANG SUIMON DAN SIAP MENANGGUNG PENYESALAN BILA FOKUS SAYA HANCUR MALAM INI"
        const val DEFAULT_PHRASE_EN =
            "I AM FULLY AWARE OF OPENING THE SUIMON GATE AND ACCEPT THE REGRET IF MY FOCUS IS BROKEN TONIGHT"

        private val IPV4_REGEX = Regex(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$",
        )

        fun isValidIpv4(value: String): Boolean = IPV4_REGEX.matches(value.trim())

        fun normalizeDomain(raw: String): String {
            return raw.trim()
                .lowercase()
                .removePrefix("https://")
                .removePrefix("http://")
                .substringBefore("/")
                .substringBefore(":")
                .trim('.')
        }
    }
}
