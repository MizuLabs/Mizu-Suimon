package io.github.mizulabs.suimon

import android.app.Application
import io.github.mizulabs.suimon.data.SuimonPreferencesRepository
import io.github.mizulabs.suimon.schedule.FocusScheduler
import io.github.mizulabs.suimon.vpn.SuimonNotifications
import io.github.mizulabs.suimon.vpn.VpnNetworkMonitor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class SuimonApplication : Application() {

    lateinit var preferencesRepository: SuimonPreferencesRepository
        private set

    private lateinit var vpnNetworkMonitor: VpnNetworkMonitor
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        preferencesRepository = SuimonPreferencesRepository(this)
        SuimonNotifications.ensureChannels(this)

        vpnNetworkMonitor = VpnNetworkMonitor(this, preferencesRepository).also {
            it.register()
        }

        appScope.launch {
            val now = System.currentTimeMillis()
            preferencesRepository.clearExpiredOverride(now)
            val prefs = preferencesRepository.getSnapshot()
            FocusScheduler.rescheduleAll(this@SuimonApplication, prefs, now)
        }
    }
}
