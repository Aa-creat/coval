package dev.coval.app.media

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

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
                IncomingMediaRequestNotifier.cancelScreenCastNotification(context)
                val currentPeer = AndroidMediaSessionHub.pendingCastRequestPeerId.value
                if (IncomingMediaRequestPolicy.matchesPendingScreenCast(currentPeer, peerId)) {
                    val effectiveSessionId = sessionId.ifBlank {
                        AndroidMediaSessionHub.currentPendingCastSessionId()
                    }
                    AndroidMediaSessionHub.consumePendingCastRequest()
                    AndroidMediaSessionHub.sendCastResponse(
                        peerId = peerId,
                        sessionId = effectiveSessionId,
                        accepted = false,
                        error = "user_denied",
                    )
                }
            }

            IncomingMediaRequestKind.VIRTUAL_CAM -> {
                IncomingMediaRequestNotifier.cancelVirtualCamNotification(context)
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
                    AndroidMediaSessionHub.sendVcamResponse(
                        peerId = currentReq.peerId,
                        sessionId = currentReq.sessionId,
                        accepted = false,
                        error = "user_denied",
                    )
                }
            }
        }
    }

    companion object {
        const val ACTION_REJECT_MEDIA_REQUEST = "dev.coval.app.action.REJECT_MEDIA_REQUEST"
        const val EXTRA_REQUEST_KIND = "extra_request_kind"
        const val EXTRA_PEER_ID = "extra_peer_id"
        const val EXTRA_SESSION_ID = "extra_session_id"
    }
}
