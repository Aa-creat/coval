package dev.coval.app.ime

import android.inputmethodservice.InputMethodService
import android.view.KeyEvent

/**
 * Tier 2 fallback IME process for cross-screen Unicode/CJK input when Gboard Bridge is unavailable.
 */
class BridgeInputMethodService : InputMethodService() {
    override fun onCreate() {
        super.onCreate()
        activeInstance = this
    }

    override fun onDestroy() {
        if (activeInstance === this) activeInstance = null
        super.onDestroy()
    }

    companion object {
        @Volatile private var activeInstance: BridgeInputMethodService? = null

        fun commitText(text: String): Boolean {
            val ic = activeInstance?.currentInputConnection ?: return false
            return ic.commitText(text, 1)
        }

        fun performEditorAction(editorAction: Int): Boolean {
            val ic = activeInstance?.currentInputConnection ?: return false
            return ic.performEditorAction(editorAction)
        }

        fun dispatchLogicalKey(logicalKey: Int): Boolean {
            val ic = activeInstance?.currentInputConnection ?: return false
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
                else -> return false
            }
            return ic.sendKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, keyCode)) &&
                ic.sendKeyEvent(KeyEvent(KeyEvent.ACTION_UP, keyCode))
        }
    }
}
