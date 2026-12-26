package dev.coval.app.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Point
import android.graphics.RectF
import android.provider.DocumentsContract
import android.view.View
import android.webkit.MimeTypeMap
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.app.service.RemoteVfsEntry

/**
 * Starts a native Android cross-app drag-and-drop operation with a compact pill drag shadow
 * and SAF document URI (DRAG_FLAG_GLOBAL | DRAG_FLAG_GLOBAL_URI_READ).
 * Triggered directly from combinedClickable(onLongClick) so child click handlers never swallow it.
 */
internal fun startCovalFileDragOut(
    view: View,
    context: Context,
    peerId: String?,
    entry: RemoteVfsEntry
): Boolean {
    if (peerId.isNullOrBlank() || entry.isDirectory) return false
    val docUri = DocumentsContract.buildDocumentUri(
        AndroidSynergyHub.DOCUMENTS_AUTHORITY,
        "$peerId:${entry.posixPath}"
    )
    val ext = entry.name.substringAfterLast('.', "").lowercase()
    val mime = (if (ext.isNotEmpty()) MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) else null)
        ?: context.contentResolver.getType(docUri)
        ?: "application/octet-stream"
    val clip = ClipData(
        ClipDescription(entry.name, arrayOf(mime, ClipDescription.MIMETYPE_TEXT_URILIST)),
        ClipData.Item(docUri)
    )
    val shadow = CompactFileDragShadow(entry.name)
    val flags = View.DRAG_FLAG_GLOBAL or View.DRAG_FLAG_GLOBAL_URI_READ
    return runCatching { view.startDragAndDrop(clip, shadow, null, flags) }.getOrDefault(false)
}

private class CompactFileDragShadow(private val label: String) : View.DragShadowBuilder() {
    private val widthPx = 420
    private val heightPx = 112

    override fun onProvideShadowMetrics(outShadowSize: Point, outShadowTouchPoint: Point) {
        outShadowSize.set(widthPx, heightPx)
        outShadowTouchPoint.set(widthPx / 2, heightPx / 2)
    }

    override fun onDrawShadow(canvas: Canvas) {
        val bgPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.argb(235, 30, 41, 59)
        }
        val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.WHITE
            textSize = 36f
        }
        val rect = RectF(4f, 4f, widthPx - 4f, heightPx - 4f)
        canvas.drawRoundRect(rect, 32f, 32f, bgPaint)
        val trimmed = if (label.length > 16) label.take(15) + "…" else label
        canvas.drawText(trimmed, 32f, heightPx * 0.62f, textPaint)
    }
}
