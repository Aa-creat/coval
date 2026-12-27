package dev.coval.app.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import dev.coval.app.service.MediaCastForegroundService

@Composable
fun RemoteVcamRequestEffect() {
    val context = LocalContext.current
    val incomingVcamReqPeerId by AndroidMediaSessionHub.pendingVcamRequestPeerId.collectAsState()
    val vcamStopTick by AndroidMediaSessionHub.vcamStopTick.collectAsState()
    var pendingVcamTargetPeerId by remember { mutableStateOf<String?>(null) }

    fun launchVcamService(peerId: String, includeMic: Boolean) {
        val svcIntent = Intent(context, MediaCastForegroundService::class.java).apply {
            putExtra(MediaCastForegroundService.EXTRA_HAS_CAMERA, true)
            putExtra(MediaCastForegroundService.EXTRA_HAS_MIC, includeMic)
            putExtra(MediaCastForegroundService.EXTRA_USE_FRONT_CAMERA, false)
            putExtra(MediaCastForegroundService.EXTRA_PEER_ID, peerId)
        }
        ContextCompat.startForegroundService(context, svcIntent)
    }

    val vcamPermLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestMultiplePermissions()
    ) { grants ->
        val targetId = pendingVcamTargetPeerId ?: return@rememberLauncherForActivityResult
        pendingVcamTargetPeerId = null
        val camOk = grants[Manifest.permission.CAMERA] == true ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        if (!camOk) return@rememberLauncherForActivityResult
        val micOk = grants[Manifest.permission.RECORD_AUDIO] == true ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
        launchVcamService(targetId, micOk)
    }

    LaunchedEffect(incomingVcamReqPeerId) {
        val reqPeer = incomingVcamReqPeerId ?: return@LaunchedEffect
        AndroidMediaSessionHub.consumePendingVcamRequest()
        val camOk = ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        val micOk = ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
        if (camOk) {
            launchVcamService(reqPeer, micOk)
        } else {
            pendingVcamTargetPeerId = reqPeer
            vcamPermLauncher.launch(arrayOf(Manifest.permission.CAMERA, Manifest.permission.RECORD_AUDIO))
        }
    }

    LaunchedEffect(vcamStopTick) {
        if (vcamStopTick <= 0L) return@LaunchedEffect
        context.startService(
            Intent(context, MediaCastForegroundService::class.java).apply {
                action = MediaCastForegroundService.ACTION_STOP
                putExtra(MediaCastForegroundService.EXTRA_STOP_TARGET, MediaCastForegroundService.STOP_TARGET_VCAM)
            }
        )
    }
}
