package dev.coval.app

import android.app.Application
import dev.coval.app.security.AndroidIdentityStore

/**
 * Application entry point ensuring persisted AndroidKeyStore identity alias is loaded
 * before any cold-start background receiver, service, or provider invokes [AndroidIdentityStore.loadOrCreate].
 */
class CovalApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        AndroidIdentityStore.initialize(this)
    }
}
