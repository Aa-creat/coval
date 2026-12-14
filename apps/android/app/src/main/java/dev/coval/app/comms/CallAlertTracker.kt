package dev.coval.app.comms

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import androidx.core.content.ContextCompat
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.UUID

enum class CallAlertState {
    IDLE,
    RINGING,
    ANSWERED,
    ENDED,
}

data class CallAlertItem(
    val callId: String,
    val phoneNumber: String,
    val contactName: String,
    val state: CallAlertState,
    val timestampMs: Long,
)

/**
 * Tracks opt-in incoming call alerts for relay to the paired Windows desktop banner.
 */
object CallAlertTracker {
    private val _activeCall = MutableStateFlow<CallAlertItem?>(null)
    val activeCall: StateFlow<CallAlertItem?> = _activeCall.asStateFlow()

    fun hasPhoneStatePermission(context: Context): Boolean =
        ContextCompat.checkSelfPermission(context, Manifest.permission.READ_PHONE_STATE) ==
            PackageManager.PERMISSION_GRANTED

    fun onIncomingCall(
        phoneNumber: String,
        contactName: String = "",
        timestampMs: Long = System.currentTimeMillis(),
    ): CallAlertItem {
        val resolvedName = contactName.ifBlank { phoneNumber.ifBlank { "未知来电" } }
        val item = CallAlertItem(
            callId = UUID.randomUUID().toString(),
            phoneNumber = phoneNumber,
            contactName = resolvedName,
            state = CallAlertState.RINGING,
            timestampMs = timestampMs,
        )
        _activeCall.value = item
        return item
    }

    fun onCallAnswered() {
        val current = _activeCall.value ?: return
        _activeCall.value = current.copy(state = CallAlertState.ANSWERED)
    }

    fun onCallEnded() {
        _activeCall.value = null
    }

    fun dismiss(callId: String) {
        if (_activeCall.value?.callId == callId) {
            _activeCall.value = null
        }
    }
}
