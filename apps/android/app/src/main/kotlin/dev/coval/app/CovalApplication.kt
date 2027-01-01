package dev.coval.app

import android.app.Activity
import android.app.Application
import android.os.Bundle
import dev.coval.app.media.IncomingMediaRequestNotifier
import dev.coval.app.security.AndroidIdentityStore

/**
 * Application entry point ensuring persisted AndroidKeyStore identity alias is loaded
 * before any cold-start background receiver, service, or provider invokes [AndroidIdentityStore.loadOrCreate],
 * and tracking [MainActivity] foreground visibility for background media-consent notifications (#115 §4.4).
 */
class CovalApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        AndroidIdentityStore.initialize(this)
        registerActivityLifecycleCallbacks(
            object : ActivityLifecycleCallbacks {
                override fun onActivityResumed(activity: Activity) {
                    if (activity is MainActivity) {
                        IncomingMediaRequestNotifier.onMainActivityForegroundChanged(this@CovalApplication, true)
                    }
                }

                override fun onActivityPaused(activity: Activity) {
                    if (activity is MainActivity) {
                        IncomingMediaRequestNotifier.onMainActivityForegroundChanged(this@CovalApplication, false)
                    }
                }

                override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
                override fun onActivityStarted(activity: Activity) = Unit
                override fun onActivityStopped(activity: Activity) = Unit
                override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
                override fun onActivityDestroyed(activity: Activity) = Unit
            },
        )
    }
}
