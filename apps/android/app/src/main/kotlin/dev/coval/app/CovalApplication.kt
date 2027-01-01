package dev.coval.app

import android.app.Activity
import android.app.Application
import android.os.Bundle
import dev.coval.app.media.IncomingMediaRequestNotifier
import dev.coval.app.security.AndroidIdentityStore

/**
 * Application entry point ensuring persisted AndroidKeyStore identity alias is loaded
 * before any cold-start background receiver, service, or provider invokes [AndroidIdentityStore.loadOrCreate],
 * and tracking [MainActivity] foreground visibility via started-instance ref-counting
 * for background media-consent notifications (#115 §4.4).
 */
class CovalApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        AndroidIdentityStore.initialize(this)
        registerActivityLifecycleCallbacks(
            object : ActivityLifecycleCallbacks {
                private var startedMainActivities = 0

                override fun onActivityStarted(activity: Activity) {
                    if (activity is MainActivity) {
                        startedMainActivities += 1
                        if (startedMainActivities == 1) {
                            IncomingMediaRequestNotifier.onMainActivityForegroundChanged(this@CovalApplication, true)
                        }
                    }
                }

                override fun onActivityStopped(activity: Activity) {
                    if (activity is MainActivity) {
                        startedMainActivities = (startedMainActivities - 1).coerceAtLeast(0)
                        if (startedMainActivities == 0) {
                            IncomingMediaRequestNotifier.onMainActivityForegroundChanged(this@CovalApplication, false)
                        }
                    }
                }

                override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
                override fun onActivityResumed(activity: Activity) = Unit
                override fun onActivityPaused(activity: Activity) = Unit
                override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
                override fun onActivityDestroyed(activity: Activity) = Unit
            },
        )
    }
}
