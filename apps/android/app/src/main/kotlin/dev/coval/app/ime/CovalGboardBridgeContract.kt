package dev.coval.app.ime

import android.os.IBinder

/**
 * Exact binary Binder contract matching Aa-creat/Gboard-patches PROTO_V1 (GboardCovalBridgeContract.java).
 * Zero reflection, zero AIDL codegen drift, strictly bounded payloads.
 */
object CovalGboardBridgeContract {
    const val COVAL_PACKAGE_NAME = "dev.coval.app"
    const val COVAL_SERVICE_CLASS = "dev.coval.app.ime.CovalGboardBridgeService"
    const val COVAL_BIND_ACTION = "dev.coval.app.action.BIND_GBOARD_BRIDGE"

    const val DESCRIPTOR_HOST = "dev.coval.bridge.ICovalBridgeHost"
    const val DESCRIPTOR_CALLBACK = "dev.coval.bridge.IGboardBridgeCallback"
    const val DESCRIPTOR_PAIR_CALLBACK = "dev.coval.bridge.IPairResultCallback"

    const val PROTO_VERSION = 1

    const val CAP_COMMIT_TEXT = 1 shl 0
    const val CAP_DISPATCH_KEY = 1 shl 1
    const val CAP_EDITOR_ACTION = 1 shl 2
    const val CAP_PASTE_FALLBACK = 1 shl 3
    const val CAP_HIDE_LEASE = 1 shl 4
    const val CAP_CLIPBOARD_TEXT = 1 shl 5
    const val CAP_CLIPBOARD_IMAGE_PFD = 1 shl 6
    const val CAP_PRIVACY_GATE_V1 = 1 shl 7

    const val HOST_CAPABILITIES =
        CAP_COMMIT_TEXT or CAP_DISPATCH_KEY or CAP_EDITOR_ACTION or
            CAP_PASTE_FALLBACK or CAP_HIDE_LEASE or CAP_CLIPBOARD_TEXT or
            CAP_CLIPBOARD_IMAGE_PFD or CAP_PRIVACY_GATE_V1

    const val TX_HELLO = IBinder.FIRST_CALL_TRANSACTION + 0
    const val TX_REGISTER_CALLBACK = IBinder.FIRST_CALL_TRANSACTION + 1
    const val TX_REPORT_IME_STATE = IBinder.FIRST_CALL_TRANSACTION + 2
    const val TX_PUSH_LOCAL_TEXT = IBinder.FIRST_CALL_TRANSACTION + 3
    const val TX_PUSH_LOCAL_IMAGE = IBinder.FIRST_CALL_TRANSACTION + 4
    const val TX_PAIR_HANDSHAKE = IBinder.FIRST_CALL_TRANSACTION + 5
    const val TX_UNPAIR = IBinder.FIRST_CALL_TRANSACTION + 6

    const val CB_COMMIT_TEXT = IBinder.FIRST_CALL_TRANSACTION + 0
    const val CB_DISPATCH_KEY = IBinder.FIRST_CALL_TRANSACTION + 1
    const val CB_PERFORM_EDITOR_ACTION = IBinder.FIRST_CALL_TRANSACTION + 2
    const val CB_PASTE_WITH_FALLBACK = IBinder.FIRST_CALL_TRANSACTION + 3
    const val CB_APPLY_REMOTE_TEXT_CLIP = IBinder.FIRST_CALL_TRANSACTION + 4
    const val CB_APPLY_REMOTE_IMAGE_CLIP = IBinder.FIRST_CALL_TRANSACTION + 5
    const val CB_UPDATE_HIDE_LEASE = IBinder.FIRST_CALL_TRANSACTION + 6
    const val CB_RESET_IME_SESSION = IBinder.FIRST_CALL_TRANSACTION + 7

    const val PAIR_CB_ON_APPROVED = IBinder.FIRST_CALL_TRANSACTION + 0
    const val PAIR_CB_ON_REJECTED = IBinder.FIRST_CALL_TRANSACTION + 1

    const val KEY_BACKSPACE = 1
    const val KEY_DELETE = 2
    const val KEY_ENTER = 3
    const val KEY_TAB = 4
    const val KEY_ESC = 5
    const val KEY_LEFT = 6
    const val KEY_RIGHT = 7
    const val KEY_UP = 8
    const val KEY_DOWN = 9
    const val KEY_HOME = 10
    const val KEY_END = 11
    const val KEY_PAGE_UP = 12
    const val KEY_PAGE_DOWN = 13
    const val KEY_SELECT_ALL = 14
    const val KEY_COPY = 15
    const val KEY_CUT = 16
    const val KEY_PASTE = 17
    const val KEY_UNDO = 18
    const val KEY_REDO = 19

    const val MOD_SHIFT = 1 shl 0
    const val MOD_CTRL = 1 shl 1
    const val MOD_ALT = 1 shl 2
    const val MOD_META = 1 shl 3

    const val STATUS_OK = 0
    const val STATUS_DENIED_UNPAIRED = 1
    const val STATUS_DENIED_PRIVACY_GATE = 2
    const val STATUS_NO_INPUT_CONNECTION = 3
    const val STATUS_INVALID_ARGUMENT = 4
    const val STATUS_PAYLOAD_TOO_LARGE = 5
    const val STATUS_INTERNAL_ERROR = 6

    const val MAX_CLIPBOARD_TEXT_CHARS = 256 * 1024
    const val MAX_CLIPBOARD_IMAGE_BYTES = 15L * 1024L * 1024L
    const val IMAGE_IO_TIMEOUT_MS = 5_000L
    const val EXTRA_COVAL_ORIGIN_SEQ = "dev.coval.origin_seq"

    fun parseLogicalKey(name: String): Int = when (name.trim().lowercase()) {
        "backspace" -> KEY_BACKSPACE
        "delete", "del" -> KEY_DELETE
        "enter", "return" -> KEY_ENTER
        "tab" -> KEY_TAB
        "esc", "escape" -> KEY_ESC
        "left", "arrowleft" -> KEY_LEFT
        "right", "arrowright" -> KEY_RIGHT
        "up", "arrowup" -> KEY_UP
        "down", "arrowdown" -> KEY_DOWN
        "home" -> KEY_HOME
        "end" -> KEY_END
        "pageup", "page_up" -> KEY_PAGE_UP
        "pagedown", "page_down" -> KEY_PAGE_DOWN
        "select_all", "selectall" -> KEY_SELECT_ALL
        "copy" -> KEY_COPY
        "cut" -> KEY_CUT
        "paste" -> KEY_PASTE
        "undo" -> KEY_UNDO
        "redo" -> KEY_REDO
        else -> 0
    }

    fun parseModifiers(modifiers: Collection<String>): Int {
        var mask = 0
        for (m in modifiers) {
            when (m.trim().lowercase()) {
                "shift" -> mask = mask or MOD_SHIFT
                "ctrl", "control" -> mask = mask or MOD_CTRL
                "alt" -> mask = mask or MOD_ALT
                "meta", "win", "cmd", "super" -> mask = mask or MOD_META
            }
        }
        return mask
    }

    fun parseEditorAction(action: String): Int = when (action.trim().lowercase()) {
        "go" -> 2
        "search" -> 3
        "send" -> 4
        "next" -> 5
        "done" -> 6
        "previous" -> 7
        else -> 0
    }
}
