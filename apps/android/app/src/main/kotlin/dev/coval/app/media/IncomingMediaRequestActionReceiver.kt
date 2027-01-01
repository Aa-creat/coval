package dev.coval.app.media

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Internal non-exported receiver handling explicit "Reject" actions tapped directly on
 * background screen-cast or virtual-camera consent notifications (#115 §4.4).
 */
class IncomingMediaRequestActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != ACTION_REJECT_MEDIA_REQUEST) return
        val kind = IncomingMediaRequestPolicy.parseRequestKind(
            intent.getStringExtra(EXTRA_REQUEST_KIND),
        ) ?: return
        val peerId = intent.getStringExtra(EXTRA_PEER_ID).orEmpty().trim()
        val sessionId = intent.getStringExtra(EXTRA_SESSION_ID).orEmpty().trim()

        when (kind) {
            IncomingMediaRequestKind.SCREEN_CAST -> {
                val currentPeer = AndroidMediaSessionHub.pendingCastRequestPeerId.value
                val currentSessionId = AndroidMediaSessionHub.currentPendingCastSessionId()
                if (IncomingMediaRequestPolicy.matchesPendingScreenCast(
                        currentPendingPeerId = currentPeer,
                        currentPendingSessionId = currentSessionId,
                        intentPeerId = peerId,
                        intentSessionId = sessionId,
                    )
                ) {
                    val effectiveSessionId = sessionId.ifBlank { currentSessionId }
                    AndroidMediaSessionHub.consumePendingCastRequest()
                    IncomingMediaRequestNotifier.cancelScreenCastNotification(context)
                    dispatchWithGoAsync { onComplete ->
                        AndroidMediaSessionHub.sendCastResponse(
                            peerId = peerId,
                            sessionId = effectiveSessionId,
                            accepted = false,
                            error = "user_denied",
                            onComplete = onComplete,
                        )
                    }
                }
            }

            IncomingMediaRequestKind.VIRTUAL_CAM -> {
                val currentReq = AndroidMediaSessionHub.pendingVcamRequest.value
                if (currentReq != null &&
                    IncomingMediaRequestPolicy.matchesPendingVirtualCam(
                        currentPendingPeerId = currentReq.peerId,
                        currentPendingSessionId = currentReq.sessionId,
                        intentPeerId = peerId,
                        intentSessionId = sessionId,
                    )
                ) {
                    AndroidMediaSessionHub.consumePendingVcamRequest()
                    IncomingMediaRequestNotifier.cancelVirtualCamNotification(context)
                    dispatchWithGoAsync { onComplete ->
                        AndroidMediaSessionHub.sendVcamResponse(
                            peerId = currentReq.peerId,
                            sessionId = currentReq.sessionId,
                            accepted = false,
                            error = "user_denied",
                            onComplete = onComplete,
                        )
                    }
                }
            }
        }
    }

    private fun dispatchWithGoAsync(dispatch: (onComplete: () -> Unit) -> Boolean) {
        val pendingResult = runCatching { goAsync() }.getOrNull()
        val finished = AtomicBoolean(false)
        val finishOnce = {
            if (finished.compareAndSet(false, true)) {
                runCatching { pendingResult?.finish() }
            }
        }
        val enqueued = runCatching { dispatch(finishOnce) }.getOrDefault(false)
        if (!enqueued) {
            finishOnce()
        }
    }

    companion object {
        const val ACTION_REJECT_MEDIA_REQUEST = "dev.coval.app.action.REJECT_MEDIA_REQUEST"
        const val EXTRA_REQUEST_KIND = "extra_request_kind"
        const val EXTRA_PEER_ID = "extra_peer_id"
        const val EXTRA_SESSION_ID = "extra_session_id"
    }
}
