package dev.coval.app.ime

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.inputmethodservice.InputMethodService
import android.os.SystemClock
import android.provider.Settings
import android.view.KeyEvent
import androidx.core.content.ContextCompat
import dev.coval.app.service.AndroidSynergyHub

/**
 * Tier 2 fallback IME process (`:ime`) for cross-screen Unicode/CJK input when Gboard Bridge is unavailable.
 * Bridges main process RemoteImeRouter <-> `:ime` process via non-exported same-package internal IPC.
 */
class BridgeInputMethodService : InputMethodService() {
    private val ipcReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != ACTION_IME_IPC) return
            when (intent.getStringExtra(EXTRA_OP)) {
                "commit" -> intent.getStringExtra(EXTRA_TEXT)?.let { commitTextLocal(it) }
                "action" -> performEditorActionLocal(intent.getIntExtra(EXTRA_ACTION, 0))
                "key" -> dispatchLogicalKeyLocal(intent.getIntExtra(EXTRA_KEY, 0), intent.getIntExtra(EXTRA_MODS, 0))
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        val filter = IntentFilter(ACTION_IME_IPC)
        ContextCompat.registerReceiver(this, ipcReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(ipcReceiver) }
        if (activeInstance === this) activeInstance = null
        super.onDestroy()
    }

    private fun commitTextLocal(text: String): Boolean {
        val ic = currentInputConnection ?: return false
        return ic.commitText(text, 1)
    }

    private fun performEditorActionLocal(editorAction: Int): Boolean {
        val ic = currentInputConnection ?: return false
        return ic.performEditorAction(editorAction)
    }

    private fun dispatchLogicalKeyLocal(logicalKey: Int, modifiers: Int): Boolean {
        val ic = currentInputConnection ?: return false
        when (logicalKey) {
            CovalGboardBridgeContract.KEY_SELECT_ALL -> return ic.performContextMenuAction(android.R.id.selectAll)
            CovalGboardBridgeContract.KEY_COPY -> return ic.performContextMenuAction(android.R.id.copy)
            CovalGboardBridgeContract.KEY_CUT -> return ic.performContextMenuAction(android.R.id.cut)
            CovalGboardBridgeContract.KEY_PASTE -> return ic.performContextMenuAction(android.R.id.paste)
            CovalGboardBridgeContract.KEY_UNDO -> return ic.performContextMenuAction(android.R.id.undo)
            CovalGboardBridgeContract.KEY_REDO -> return ic.performContextMenuAction(android.R.id.redo)
        }
        val keyCode = when (logicalKey) {
            CovalGboardBridgeContract.KEY_BACKSPACE -> KeyEvent.KEYCODE_DEL
            CovalGboardBridgeContract.KEY_DELETE -> KeyEvent.KEYCODE_FORWARD_DEL
            CovalGboardBridgeContract.KEY_ENTER -> KeyEvent.KEYCODE_ENTER
            CovalGboardBridgeContract.KEY_TAB -> KeyEvent.KEYCODE_TAB
            CovalGboardBridgeContract.KEY_ESC -> KeyEvent.KEYCODE_ESCAPE
            CovalGboardBridgeContract.KEY_LEFT -> KeyEvent.KEYCODE_DPAD_LEFT
            CovalGboardBridgeContract.KEY_RIGHT -> KeyEvent.KEYCODE_DPAD_RIGHT
            CovalGboardBridgeContract.KEY_UP -> KeyEvent.KEYCODE_DPAD_UP
            CovalGboardBridgeContract.KEY_DOWN -> KeyEvent.KEYCODE_DPAD_DOWN
            CovalGboardBridgeContract.KEY_HOME -> KeyEvent.KEYCODE_MOVE_HOME
            CovalGboardBridgeContract.KEY_END -> KeyEvent.KEYCODE_MOVE_END
            CovalGboardBridgeContract.KEY_PAGE_UP -> KeyEvent.KEYCODE_PAGE_UP
            CovalGboardBridgeContract.KEY_PAGE_DOWN -> KeyEvent.KEYCODE_PAGE_DOWN
            else -> return false
        }
        var meta = 0
        if ((modifiers and CovalGboardBridgeContract.MOD_SHIFT) != 0) meta = meta or KeyEvent.META_SHIFT_ON
        if ((modifiers and CovalGboardBridgeContract.MOD_CTRL) != 0) meta = meta or KeyEvent.META_CTRL_ON
        if ((modifiers and CovalGboardBridgeContract.MOD_ALT) != 0) meta = meta or KeyEvent.META_ALT_ON
        val now = SystemClock.uptimeMillis()
        return ic.sendKeyEvent(KeyEvent(now, now, KeyEvent.ACTION_DOWN, keyCode, 0, meta)) &&
            ic.sendKeyEvent(KeyEvent(now, now, KeyEvent.ACTION_UP, keyCode, 0, meta))
    }

    companion object {
        private const val ACTION_IME_IPC = "dev.coval.app.internal.IME_IPC"
        private const val EXTRA_OP = "op"
        private const val EXTRA_TEXT = "text"
        private const val EXTRA_ACTION = "action"
        private const val EXTRA_KEY = "key"
        private const val EXTRA_MODS = "mods"

        @Volatile private var activeInstance: BridgeInputMethodService? = null

        internal fun isSelectedDefaultIme(defaultIme: String?, packageName: String): Boolean {
            if (defaultIme.isNullOrBlank() || packageName.isBlank()) return false
            val normalized = defaultIme.trim()
            val shortForm = "$packageName/.ime.BridgeInputMethodService"
            val fullForm = "$packageName/${BridgeInputMethodService::class.java.name}"
            return normalized == shortForm ||
                normalized == fullForm ||
                (normalized.startsWith("$packageName/") && normalized.endsWith(".BridgeInputMethodService"))
        }

        internal fun isActiveBridgeIme(context: Context): Boolean {
            if (activeInstance != null) return true
            val defaultIme = runCatching {
                Settings.Secure.getString(context.contentResolver, Settings.Secure.DEFAULT_INPUT_METHOD)
            }.getOrNull()
            return isSelectedDefaultIme(defaultIme, context.packageName)
        }

        private fun sendIpc(extras: Intent.() -> Unit): Boolean {
            val ctx = AndroidSynergyHub.getAppContext() ?: return false
            if (!isActiveBridgeIme(ctx)) return false
            val intent = Intent(ACTION_IME_IPC).setPackage(ctx.packageName).apply(extras)
            return runCatching { ctx.sendBroadcast(intent); true }.getOrDefault(false)
        }

        fun commitText(text: String): Boolean =
            activeInstance?.commitTextLocal(text) ?: sendIpc { putExtra(EXTRA_OP, "commit"); putExtra(EXTRA_TEXT, text) }

        fun performEditorAction(editorAction: Int): Boolean =
            activeInstance?.performEditorActionLocal(editorAction) ?: sendIpc { putExtra(EXTRA_OP, "action"); putExtra(EXTRA_ACTION, editorAction) }

        fun dispatchLogicalKey(logicalKey: Int, modifiers: Int = 0): Boolean =
            activeInstance?.dispatchLogicalKeyLocal(logicalKey, modifiers) ?: sendIpc { putExtra(EXTRA_OP, "key"); putExtra(EXTRA_KEY, logicalKey); putExtra(EXTRA_MODS, modifiers) }
    }
}
