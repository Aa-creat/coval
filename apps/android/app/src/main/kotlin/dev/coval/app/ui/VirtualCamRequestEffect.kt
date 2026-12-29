package dev.coval.app.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import dev.coval.app.media.AndroidMediaSessionHub
import dev.coval.app.media.PendingVcamRequest
import dev.coval.app.security.AndroidTrustStore
import dev.coval.app.service.MediaCastForegroundService

@Composable
fun RemoteVcamRequestEffect() {
    val context = LocalContext.current
    val incomingReq by AndroidMediaSessionHub.pendingVcamRequest.collectAsState()
    val vcamStopTick by AndroidMediaSessionHub.vcamStopTick.collectAsState()
    var pendingPermReq by remember { mutableStateOf<PendingVcamRequest?>(null) }

    fun launchVcamService(req: PendingVcamRequest) {
        val svcIntent = Intent(context, MediaCastForegroundService::class.java).apply {
            putExtra(MediaCastForegroundService.EXTRA_HAS_CAMERA, true)
            putExtra(MediaCastForegroundService.EXTRA_USE_FRONT_CAMERA, req.useFront)
            putExtra(MediaCastForegroundService.EXTRA_PEER_ID, req.peerId)
            putExtra(MediaCastForegroundService.EXTRA_SESSION_ID, req.sessionId)
        }
        ContextCompat.startForegroundService(context, svcIntent)
    }

    val camPermLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        val req = pendingPermReq ?: return@rememberLauncherForActivityResult
        pendingPermReq = null
        val camOk = granted ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        if (camOk) {
            AndroidMediaSessionHub.sendVcamResponse(req.peerId, req.sessionId, accepted = true)
            launchVcamService(req)
        } else {
            AndroidMediaSessionHub.sendVcamResponse(req.peerId, req.sessionId, accepted = false, error = "camera_permission_denied")
        }
    }

    incomingReq?.let { req ->
        val peerName = remember(req.peerId) {
            AndroidTrustStore.loadAll(context).firstOrNull { it.deviceId == req.peerId }?.deviceName
                ?: req.peerId.take(8)
        }
        val lensLabel = if (req.useFront) "前置" else "后置"
        AlertDialog(
            onDismissRequest = {
                AndroidMediaSessionHub.consumePendingVcamRequest()
                AndroidMediaSessionHub.sendVcamResponse(req.peerId, req.sessionId, accepted = false, error = "user_denied")
            },
            title = { Text("虚拟摄像头请求") },
            text = { Text("「$peerName」请求使用您的手机${lensLabel}摄像头作为虚拟摄像头，是否允许？") },
            confirmButton = {
                Button(onClick = {
                    AndroidMediaSessionHub.consumePendingVcamRequest()
                    val camOk = ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
                    if (camOk) {
                        AndroidMediaSessionHub.sendVcamResponse(req.peerId, req.sessionId, accepted = true)
                        launchVcamService(req)
                    } else {
                        pendingPermReq = req
                        camPermLauncher.launch(Manifest.permission.CAMERA)
                    }
                }) {
                    Text("允许")
                }
            },
            dismissButton = {
                TextButton(onClick = {
                    AndroidMediaSessionHub.consumePendingVcamRequest()
                    AndroidMediaSessionHub.sendVcamResponse(req.peerId, req.sessionId, accepted = false, error = "user_denied")
                }) {
                    Text("拒绝")
                }
            }
        )
    }

    LaunchedEffect(vcamStopTick) {
        if (vcamStopTick <= 0L) return@LaunchedEffect
        pendingPermReq = null
        context.startService(
            Intent(context, MediaCastForegroundService::class.java).apply {
                action = MediaCastForegroundService.ACTION_STOP
                putExtra(MediaCastForegroundService.EXTRA_STOP_TARGET, MediaCastForegroundService.STOP_TARGET_VCAM)
            }
        )
    }
}
