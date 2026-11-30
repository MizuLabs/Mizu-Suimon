# 水門 Suimon

**Suimon (水門)** is an on-device **Local VPN** firewall and DNS filter for Android (with zero external VPN servers) built with Kotlin and Jetpack Compose. It is designed to protect focus, block distracting apps and domains, and resist impulsive bypasses.

---

## Features

- **Two Local Gate Modes**
  - **Per-App Firewall (Split-Tunneling):** Cuts off internet access exclusively for selected apps while keeping other apps connected normally.
  - **Force Custom DNS (Full-Tunnel Lockdown-Safe):** Routes all DNS queries to **Family DNS** presets (AdGuard Family, Cloudflare Family, CleanBrowsing Family) or a **Custom IPv4 DNS**, paired with a local **Custom Domain Blocklist** (`NXDOMAIN` + HTTPS reset).
- **Browser Anti-Bypass**
  - Drops **QUIC (UDP 443)** to prevent HTTP/3 bypasses.
  - Blocks popular **DoH** and **DoT** resolver IPs/hostnames on ports `443` and `853`.
  - Inspects **TLS ClientHello SNI** and terminates connections to blocklisted domains via TCP RST.
  - Forwards allowed DNS queries over **DoH (DNS-over-HTTPS)** with TLS Keep-Alive pooling and local caching.
- **Automatic Focus Schedule & Self-Healing**
  - Custom start/end hours (including overnight windows) scheduled via `AlarmManager.setExactAndAllowWhileIdle`.
  - **Stand-by Always-On Pass-Through** so internet works normally outside focus hours when Android's *Always-On VPN* is enabled.
  - Multi-layer recovery via `onTaskRemoved`, `AlarmManager`, `WorkManager`, `BOOT_COMPLETED`, and **Device Admin** (anti-uninstall).
- **4-Stage Deactivation Ritual (Anti-Impulse)**
  - **Stage 1:** Reflection warning + 10-second countdown.
  - **Stage 2:** Manual phrase re-typing (custom min. 50 characters or default) with **anti-paste** + 10-second post-match timer.
  - **Stage 3:** 5-second stationary hold confirmation (releasing early resets to `0%`).
  - **Stage 4:** Non-dismissable final awareness dialog (5-second wait) before shutting down the VPN.
- **Material 3 Dynamic Color & Bilingual UI**
  - Adapts to Android 12+ system colors (`dynamicLightColorScheme` / `dynamicDarkColorScheme`).
  - Supports **English** (`values`) and **Indonesian** (`values-in`), defaulting to the device's system language with instant switching in **Settings**.

---

## Tech Stack

- **Language:** Kotlin
- **UI:** Jetpack Compose, Material 3 (Dynamic Color)
- **Networking:** Android `VpnService`, single-thread non-blocking Java NIO `Selector` (`LocalTcpForwarder`, `LocalUdpForwarder`), DoH TLS pooling (`LocalDnsForwarder`)
- **Persistence & Scheduling:** Jetpack DataStore Preferences, WorkManager, AlarmManager, DevicePolicyManager

---

## Project Structure

```text
app/src/main/java/io/github/mizulabs/suimon/
├── admin/          # Device Admin receiver & helper
├── data/           # Preferences, DataStore repository, runtime state, installed apps
├── schedule/       # Focus schedule policy, AlarmManager scheduler, Watchdog & Boot receivers
├── ui/             # ViewModel, screens, Material 3 theme, localization helper, components
└── vpn/            # SuimonVpnService, PacketInspector, DoH/DNS sinkhole, NIO forwarders
```

---

## Build & Test

- **Package ID:** `io.github.mizulabs.suimon`
- **Min SDK:** 24 (Android 7.0) • **Target SDK:** 37

```bash
# Build debug APK
./gradlew assembleDebug

# Run unit tests
./gradlew testDebugUnitTest

# Install on connected device / emulator
./gradlew installDebug
```
