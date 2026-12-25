package dev.coval.app.ui

import android.content.ClipData
import android.content.Context
import android.provider.DocumentsContract
import android.view.View
import androidx.compose.foundation.gestures.detectDragGesturesAfterLongPress
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalView
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.app.service.RemoteVfsEntry

/**
 * Enables Android cross-app drag-and-drop on long press for remote gallery photos and recent files
 * using SAF document URIs with DRAG_FLAG_GLOBAL | DRAG_FLAG_GLOBAL_URI_READ.
 */
@Composable
internal fun Modifier.covalDragOutFile(
    context: Context,
    peerId: String?,
    entry: RemoteVfsEntry
): Modifier = composed {
    val view = LocalView.current
    if (peerId.isNullOrBlank() || entry.isDirectory) return@composed this
    this.pointerInput(peerId, entry.posixPath) {
        detectDragGesturesAfterLongPress(
            onDragStart = {
                val docUri = DocumentsContract.buildDocumentUri(
                    AndroidSynergyHub.DOCUMENTS_AUTHORITY,
                    "$peerId:${entry.posixPath}"
                )
                val clip = ClipData.newUri(context.contentResolver, entry.name, docUri)
                val shadow = View.DragShadowBuilder(view)
                val flags = View.DRAG_FLAG_GLOBAL or View.DRAG_FLAG_GLOBAL_URI_READ
                runCatching { view.startDragAndDrop(clip, shadow, null, flags) }
            },
            onDrag = { _, _ -> }
        )
    }
}
