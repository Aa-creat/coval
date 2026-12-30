package dev.coval.app.ui

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.provider.DocumentsContract
import android.webkit.MimeTypeMap
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Cast
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Notifications
import androidx.compose.material.icons.rounded.PhotoLibrary
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.coval.app.media.AndroidMediaSessionHub
import dev.coval.app.security.AndroidTrustStore
import dev.coval.app.service.AndroidNotificationStore
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.app.service.RemoteVfsEntry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private enum class FeatureSecondaryPage { NONE, GALLERY, SCREEN_CAST }
private enum class FeatureOverlayCard { NONE, CLIPBOARD, FILES, NOTIFICATIONS, RECENT }

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun FeaturesTab(isExpandedScreen: Boolean = false) {
    val context = LocalContext.current
    LaunchedEffect(Unit) { AndroidSynergyHub.init(context) }

    val deviceClipboards by AndroidSynergyHub.deviceClipboards.collectAsState()
    val remoteNotifications by AndroidNotificationStore.notifications.collectAsState()
    val activeCast by AndroidMediaSessionHub.activeSession.collectAsState()
    val connectedIds by AndroidSynergyHub.onlinePeerIds.collectAsState()
    val trustedPeers = remember(connectedIds) { AndroidTrustStore.loadAll(context) }
    val onlinePeers = remember(trustedPeers, connectedIds) { trustedPeers.filter { connectedIds.contains(it.deviceId) } }

    var selectedPeerId by rememberSaveable { mutableStateOf<String?>(null) }
    val activePeer = onlinePeers.firstOrNull { it.deviceId == selectedPeerId } ?: onlinePeers.firstOrNull()
    var feedbackBanner by remember { mutableStateOf<String?>(null) }

    var activePage by rememberSaveable(activePeer?.deviceId) { mutableStateOf(FeatureSecondaryPage.NONE) }
    var activeOverlay by rememberSaveable { mutableStateOf(FeatureOverlayCard.NONE) }

    var rootFolders by remember { mutableStateOf<List<RemoteVfsEntry>>(emptyList()) }
    var galleryPhotos by remember { mutableStateOf<List<RemoteVfsEntry>>(emptyList()) }
    var recentFiles by remember { mutableStateOf<List<RemoteVfsEntry>>(emptyList()) }

    LaunchedEffect(activePeer?.deviceId) {
        val peer = activePeer
        if (peer == null) {
            rootFolders = emptyList(); galleryPhotos = emptyList(); recentFiles = emptyList()
            return@LaunchedEffect
        }
        withContext(Dispatchers.IO) {
            val root = AndroidSynergyHub.requestRemoteVfsListBlocking(peer.deviceId, "/").orEmpty()
            val dirs = root.filter { it.isDirectory && !it.name.startsWith(".") && !it.name.startsWith("$") }
            val imgExts = setOf("jpg", "jpeg", "png", "webp", "gif", "bmp", "heic", "heif")
            val ignoredRecentExts = setOf("lnk", "url", "ini", "tmp", "db")
            val photos = buildList {
                for (path in listOf("/DCIM/Camera", "/DCIM/Screenshots", "/Pictures/Screenshots", "/Pictures")) {
                    addAll(AndroidSynergyHub.requestRemoteVfsListBlocking(peer.deviceId, path).orEmpty()
                        .filter { !it.isDirectory && it.name.substringAfterLast('.', "").lowercase() in imgExts })
                }
            }.distinctBy { it.posixPath }.sortedByDescending { it.modifiedMs }
            val recent = buildList {
                addAll(root.filter { !it.isDirectory && !it.name.startsWith(".") && it.name.substringAfterLast('.', "").lowercase() !in ignoredRecentExts })
                for (path in listOf("/Download", "/Documents", "/Desktop", "/DCIM/Camera", "/Pictures")) {
                    addAll(AndroidSynergyHub.requestRemoteVfsListBlocking(peer.deviceId, path).orEmpty()
                        .filter { !it.isDirectory && !it.name.startsWith(".") && it.name.substringAfterLast('.', "").lowercase() !in ignoredRecentExts })
                }
            }.distinctBy { it.posixPath }.sortedByDescending { it.modifiedMs }.take(24)
            rootFolders = dirs
            galleryPhotos = photos
            recentFiles = recent
        }
    }

    val openPeerFiles: () -> Unit = {
        activePeer?.let { p ->
            if (!openSystemFilesForPeer(context, p.deviceId)) {
                feedbackBanner = "请打开系统「文件」应用并在侧边栏选择「${p.deviceName}」"
            }
        }
        Unit
    }
    val openRemoteFile: (RemoteVfsEntry) -> Unit = { entry ->
        activePeer?.let { p ->
            if (!openRemoteFileDirectly(context, p.deviceId, entry)) {
                feedbackBanner = "未找到可打开「${entry.name}」的应用"
            }
        }
        Unit
    }
    val openRemoteFolder: (RemoteVfsEntry) -> Unit = { folder ->
        activePeer?.let { p ->
            if (!openSystemFolderForPeer(context, p.deviceId, folder.posixPath)) openPeerFiles()
        }
        Unit
    }

    when (activePage) {
        FeatureSecondaryPage.GALLERY -> if (activePeer != null) {
            AllPhotosGalleryPage(
                peerId = activePeer.deviceId,
                peerName = activePeer.deviceName,
                photos = galleryPhotos,
                isExpandedScreen = isExpandedScreen,
                onBack = { activePage = FeatureSecondaryPage.NONE },
                onOpenFile = openRemoteFile
            )
            return
        }
        FeatureSecondaryPage.SCREEN_CAST -> {
            ScreenCastSecondaryPage(
                activePeer = activePeer,
                isExpandedScreen = isExpandedScreen,
                onBack = { activePage = FeatureSecondaryPage.NONE },
                onFeedback = { feedbackBanner = it }
            )
            return
        }
        FeatureSecondaryPage.NONE -> Unit
    }

    when (activeOverlay) {
        FeatureOverlayCard.CLIPBOARD -> ClipboardExpandedOverlayDialog(
            context = context,
            items = deviceClipboards,
            isExpandedScreen = isExpandedScreen,
            onDismiss = { activeOverlay = FeatureOverlayCard.NONE },
            onFeedback = { feedbackBanner = it }
        )
        FeatureOverlayCard.FILES -> FilesOverlayDialog(
            peerName = activePeer?.deviceName,
            folders = rootFolders,
            onDismiss = { activeOverlay = FeatureOverlayCard.NONE },
            onOpenRoot = openPeerFiles,
            onOpenFolder = openRemoteFolder
        )
        FeatureOverlayCard.NOTIFICATIONS -> NotificationsOverlayDialog(
            items = remoteNotifications,
            onDismiss = { activeOverlay = FeatureOverlayCard.NONE },
            onReply = { item, txt ->
                AndroidSynergyHub.sendNotificationAction(item.peerId, item.key, "reply", txt)
                feedbackBanner = "已发送回复至「${item.peerName}」"
            },
            onDismissItem = { item ->
                AndroidSynergyHub.sendNotificationAction(item.peerId, item.key, "dismiss")
            }
        )
        FeatureOverlayCard.RECENT -> RecentFilesOverlayDialog(
            context = context,
            peerId = activePeer?.deviceId,
            peerName = activePeer?.deviceName,
            recentFiles = recentFiles,
            onDismiss = { activeOverlay = FeatureOverlayCard.NONE },
            onOpenFile = openRemoteFile
        )
        FeatureOverlayCard.NONE -> Unit
    }

    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .then(if (isExpandedScreen) Modifier.widthIn(max = 1040.dp) else Modifier)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = if (isExpandedScreen) 28.dp else 16.dp, vertical = if (isExpandedScreen) 16.dp else 8.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            feedbackBanner?.let { msg ->
                Surface(modifier = Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.large, color = MaterialTheme.colorScheme.secondaryContainer) {
                    Text(msg, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSecondaryContainer, modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp))
                }
            }

            // 1. 公共功能（所有设备）：剪贴板 -> 屏幕共享（显示所有在线设备）+ 通知（所有设备）
            ClipboardStripCard(
                context = context,
                items = deviceClipboards,
                isExpandedScreen = isExpandedScreen,
                onSyncLocal = { feedbackBanner = AndroidSynergyHub.sendCurrentSystemClipboard(context) },
                onExpandOverlay = { activeOverlay = FeatureOverlayCard.CLIPBOARD },
                onFeedback = { feedbackBanner = it }
            )

            // 公共：屏幕共享（列出所有在线设备一键查看）+ 通知（所有设备）
            val incomingCastPeers by dev.coval.app.media.CvmdMediaTransport.activeIncomingPeers.collectAsState()
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.extraLarge,
                color = MaterialTheme.colorScheme.surfaceContainerLow
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Rounded.Cast, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Text("屏幕共享（所有设备）", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                    }
                    activeCast?.takeIf { it.isCastingOut }?.let { cast ->
                        val targetName = trustedPeers.firstOrNull { it.deviceId == cast.peerId }?.deviceName ?: cast.peerId.take(8)
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = MaterialTheme.shapes.medium,
                            color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.72f)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = "正在向「$targetName」提供屏幕画面",
                                    style = MaterialTheme.typography.labelLarge,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f)
                                )
                                androidx.compose.material3.FilledTonalButton(
                                    onClick = {
                                        AndroidSynergyHub.sendRawControl(
                                            cast.peerId,
                                            AndroidMediaSessionHub.buildSignalEnvelope(dev.coval.core.media.RtcSignalPayload(cast.sessionId, "stop"))
                                        )
                                        dev.coval.app.media.CvmdMediaTransport.stopOutbound(dev.coval.app.media.CvmdMediaTransport.OWNER_SCREEN_CAST)
                                        AndroidMediaSessionHub.stopActiveCast()
                                        context.startService(
                                            Intent(context, dev.coval.app.service.MediaCastForegroundService::class.java).apply {
                                                action = dev.coval.app.service.MediaCastForegroundService.ACTION_STOP
                                                putExtra(
                                                    dev.coval.app.service.MediaCastForegroundService.EXTRA_STOP_TARGET,
                                                    dev.coval.app.service.MediaCastForegroundService.STOP_TARGET_CAST
                                                )
                                            }
                                        )
                                        feedbackBanner = "已停止向「$targetName」共享屏幕"
                                    },
                                    shape = MaterialTheme.shapes.medium
                                ) { Text("停止共享") }
                            }
                        }
                    }
                    if (onlinePeers.isEmpty()) {
                        Text("连接设备后，可在此一键查看任意在线设备的屏幕。", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    } else {
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            onlinePeers.forEach { p ->
                                val receiving = p.deviceId in incomingCastPeers
                                androidx.compose.material3.FilledTonalButton(
                                    onClick = {
                                        if (!receiving) {
                                            val sid = "pull-${System.nanoTime()}"
                                            AndroidSynergyHub.sendRawControl(
                                                p.deviceId,
                                                AndroidMediaSessionHub.buildSignalEnvelope(dev.coval.core.media.RtcSignalPayload(sid, "cast_request"))
                                            )
                                            feedbackBanner = "已请求查看「${p.deviceName}」屏幕"
                                        }
                                        dev.coval.app.ScreenCastWindowActivity.launch(context, p.deviceId, p.deviceName)
                                    },
                                    shape = MaterialTheme.shapes.large
                                ) {
                                    Text(if (receiving) "打开「${p.deviceName}」窗口" else "查看「${p.deviceName}」屏幕")
                                }
                            }
                        }
                    }
                }
            }

            VirtualPeripheralCard(onlinePeers = onlinePeers, onFeedback = { feedbackBanner = it })

            HubCompactTileCard(
                tile = HubTileSpec(
                    "通知（所有设备）",
                    if (remoteNotifications.isEmpty()) "暂无来自其他设备的通知" else "${remoteNotifications.size} 条未读",
                    Icons.Rounded.Notifications,
                    "悬浮展开"
                ) { activeOverlay = FeatureOverlayCard.NOTIFICATIONS },
                modifier = Modifier.fillMaxWidth()
            )

            // 2. 按设备切换的专属功能：相册 / 文件 / 最近
            if (onlinePeers.size > 1) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    onlinePeers.forEach { p ->
                        FilterChip(
                            selected = p.deviceId == activePeer?.deviceId,
                            onClick = { selectedPeerId = p.deviceId },
                            label = { Text(p.deviceName) }
                        )
                    }
                }
            }

            val tileItems = listOf(
                HubTileSpec("相册", if (activePeer == null) "未连接设备" else "共 ${galleryPhotos.size} 张照片", Icons.Rounded.PhotoLibrary, "进入") {
                    if (activePeer != null) activePage = FeatureSecondaryPage.GALLERY else feedbackBanner = "请先连接设备"
                },
                HubTileSpec("文件", if (activePeer == null) "未连接设备" else "${rootFolders.size} 个目录", Icons.Rounded.Folder, "悬浮展开") {
                    if (activePeer != null) activeOverlay = FeatureOverlayCard.FILES else feedbackBanner = "请先连接设备"
                },
                HubTileSpec("最近", if (recentFiles.isEmpty()) "暂无最近文件" else "${recentFiles.size} 个最近文件", Icons.Rounded.History, "悬浮展开") {
                    activeOverlay = FeatureOverlayCard.RECENT
                }
            )

            BoxWithConstraints(modifier = Modifier.fillMaxWidth()) {
                val cols = (maxWidth.value / 210f).toInt().coerceIn(2, 5)
                val rows = tileItems.chunked(cols)
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    rows.forEach { rowTiles ->
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            rowTiles.forEach { tile ->
                                HubCompactTileCard(tile = tile, modifier = Modifier.weight(1f))
                            }
                            repeat(cols - rowTiles.size) { Spacer(modifier = Modifier.weight(1f)) }
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(72.dp))
        }
    }
}

private data class HubTileSpec(
    val title: String,
    val subtitle: String,
    val icon: ImageVector,
    val actionHint: String,
    val onClick: () -> Unit
)

@Composable
private fun HubCompactTileCard(tile: HubTileSpec, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier.height(132.dp).clickable(onClick = tile.onClick),
        shape = MaterialTheme.shapes.extraLarge,
        color = MaterialTheme.colorScheme.surfaceContainerLow
    ) {
        Column(
            modifier = Modifier.fillMaxSize().padding(16.dp),
            verticalArrangement = Arrangement.SpaceBetween
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Surface(shape = CircleShape, color = MaterialTheme.colorScheme.primaryContainer, modifier = Modifier.size(36.dp)) {
                    Icon(tile.icon, contentDescription = null, tint = MaterialTheme.colorScheme.onPrimaryContainer, modifier = Modifier.padding(8.dp))
                }
                Text(tile.title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(tile.subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(tile.actionHint, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
            }
        }
    }
}

private fun openRemoteFileDirectly(context: Context, peerId: String, entry: RemoteVfsEntry): Boolean {
    val docUri = DocumentsContract.buildDocumentUri(AndroidSynergyHub.DOCUMENTS_AUTHORITY, "$peerId:${entry.posixPath}")
    val ext = entry.name.substringAfterLast('.', "").lowercase()
    val mime = if (ext.isNotEmpty()) MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "*/*" else "*/*"
    val isApk = ext == "apk" || ext == "apks" || ext == "xapk"
    val grantFlags = if (isApk) Intent.FLAG_GRANT_READ_URI_PERMISSION else (Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
    val intent = Intent(Intent.ACTION_VIEW).apply {
        setDataAndType(docUri, mime)
        clipData = ClipData.newRawUri(entry.name, docUri)
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or grantFlags)
    }
    return runCatching { context.startActivity(intent); true }.getOrElse {
        val chooser = Intent.createChooser(intent, "打开 ${entry.name}").apply { addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or grantFlags) }
        runCatching { context.startActivity(chooser); true }.getOrDefault(false)
    }
}

private fun openSystemFolderForPeer(context: Context, peerId: String, posixPath: String): Boolean {
    val docUri = DocumentsContract.buildDocumentUri(AndroidSynergyHub.DOCUMENTS_AUTHORITY, "$peerId:$posixPath")
    val baseIntent = Intent(Intent.ACTION_VIEW).apply {
        setDataAndType(docUri, DocumentsContract.Document.MIME_TYPE_DIR)
        putExtra(DocumentsContract.EXTRA_INITIAL_URI, docUri)
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
    }
    for (pkg in listOf("com.google.android.documentsui", "com.android.documentsui")) {
        val targeted = Intent(baseIntent).setPackage(pkg)
        if (runCatching { context.startActivity(targeted); true }.getOrDefault(false)) return true
    }
    return runCatching { context.startActivity(baseIntent); true }.getOrDefault(false)
}

private fun openSystemFilesForPeer(context: Context, peerId: String): Boolean {
    val rootUri = DocumentsContract.buildRootUri(AndroidSynergyHub.DOCUMENTS_AUTHORITY, peerId)
    val intent = Intent(Intent.ACTION_VIEW).apply {
        setDataAndType(rootUri, DocumentsContract.Root.MIME_TYPE_ITEM)
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
    }
    return runCatching { context.startActivity(intent); true }.getOrElse {
        val fallback = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
            putExtra(DocumentsContract.EXTRA_INITIAL_URI, rootUri)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        runCatching { context.startActivity(fallback); true }.getOrDefault(false)
    }
}
