package dev.coval.app.ui

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.provider.DocumentsContract
import android.webkit.MimeTypeMap
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import dev.coval.app.security.AndroidTrustStore
import dev.coval.app.service.AndroidNotificationStore
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.app.service.RemoteVfsEntry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun FeaturesTab(isExpandedScreen: Boolean = false) {
    val context = LocalContext.current
    LaunchedEffect(Unit) { AndroidSynergyHub.init(context) }

    val deviceClipboards by AndroidSynergyHub.deviceClipboards.collectAsState()
    val remoteNotifications by AndroidNotificationStore.notifications.collectAsState()
    val connectedIds by AndroidSynergyHub.onlinePeerIds.collectAsState()
    val trustedPeers = remember(connectedIds) { AndroidTrustStore.loadAll(context) }
    val onlinePeers = remember(trustedPeers, connectedIds) { trustedPeers.filter { connectedIds.contains(it.deviceId) } }

    var selectedPeerId by remember { mutableStateOf<String?>(null) }
    val activePeer = onlinePeers.firstOrNull { it.deviceId == selectedPeerId } ?: onlinePeers.firstOrNull()
    var feedbackBanner by remember { mutableStateOf<String?>(null) }

    var loadingRemote by remember { mutableStateOf(false) }
    var showAllPhotosGallery by remember(activePeer?.deviceId) { mutableStateOf(false) }
    var rootFolders by remember { mutableStateOf<List<RemoteVfsEntry>>(emptyList()) }
    var galleryPhotos by remember { mutableStateOf<List<RemoteVfsEntry>>(emptyList()) }
    var recentFiles by remember { mutableStateOf<List<RemoteVfsEntry>>(emptyList()) }

    LaunchedEffect(activePeer?.deviceId) {
        val peer = activePeer
        if (peer == null) {
            rootFolders = emptyList(); galleryPhotos = emptyList(); recentFiles = emptyList()
            return@LaunchedEffect
        }
        loadingRemote = true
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
            }.distinctBy { it.posixPath }.sortedByDescending { it.modifiedMs }.take(16)
            rootFolders = dirs
            galleryPhotos = photos
            recentFiles = recent
        }
        loadingRemote = false
    }

    if (showAllPhotosGallery && activePeer != null) {
        AllPhotosGalleryPage(
            peerId = activePeer.deviceId,
            peerName = activePeer.deviceName,
            photos = galleryPhotos,
            isExpandedScreen = isExpandedScreen,
            onBack = { showAllPhotosGallery = false },
            onOpenFile = { entry ->
                if (!openRemoteFileDirectly(context, activePeer.deviceId, entry)) {
                    feedbackBanner = "未找到可打开「${entry.name}」的应用"
                }
            }
        )
        return
    }

    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .then(if (isExpandedScreen) Modifier.widthIn(max = 1040.dp) else Modifier)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = if (isExpandedScreen) 28.dp else 16.dp, vertical = if (isExpandedScreen) 16.dp else 8.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp)
        ) {
            feedbackBanner?.let { msg ->
                Surface(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(18.dp), color = MaterialTheme.colorScheme.secondaryContainer) {
                    Text(msg, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSecondaryContainer, modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp))
                }
            }

            // 1. 剪贴板 (Clipboard)
            ClipboardHubSection(
                context = context,
                items = deviceClipboards,
                isExpandedScreen = isExpandedScreen,
                onSyncLocal = { feedbackBanner = AndroidSynergyHub.sendCurrentSystemClipboard(context) },
                onFeedback = { feedbackBanner = it }
            )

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
                    if (!openSystemFolderForPeer(context, p.deviceId, folder.posixPath)) {
                        openPeerFiles()
                    }
                }
                Unit
            }

            // 2. 屏幕共享 (Screen Cast)
            ScreenCastCard(activePeer = activePeer, onFeedback = { feedbackBanner = it })

            // 3. 相册 (Gallery)
            GalleryHubSection(peerId = activePeer?.deviceId, peerName = activePeer?.deviceName, photos = galleryPhotos, loading = loadingRemote, onOpenFile = openRemoteFile, onViewAllPhotos = { showAllPhotosGallery = true })

            // 3. 通知 (Notifications - collapsible, adaptive cards, below Gallery)
            if (remoteNotifications.isNotEmpty()) {
                NotificationsHubSection(
                    items = remoteNotifications,
                    isExpandedScreen = isExpandedScreen,
                    onReply = { item, txt ->
                        AndroidSynergyHub.sendNotificationAction(item.peerId, item.key, "reply", txt)
                        feedbackBanner = "已发送回复至「${item.peerName}」"
                    },
                    onDismiss = { item ->
                        AndroidSynergyHub.sendNotificationAction(item.peerId, item.key, "dismiss")
                    }
                )
            }

            // 4. 最近 (Recent)
            RecentHubSection(peerName = activePeer?.deviceName, recentFiles = recentFiles, loading = loadingRemote, onOpenFile = openRemoteFile)

            // 4. 文件 (Files)
            FilesHubSection(peerName = activePeer?.deviceName, folders = rootFolders, isExpandedScreen = isExpandedScreen, onOpenRoot = openPeerFiles, onOpenFolder = openRemoteFolder)

            Spacer(modifier = Modifier.height(72.dp))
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
        val chooser = Intent.createChooser(intent, "打开 ${entry.name}").apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or grantFlags)
        }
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
    // Prefer AOSP/Google DocumentsUI which honors findDocumentPath() + EXTRA_INITIAL_URI to open the exact subfolder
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
