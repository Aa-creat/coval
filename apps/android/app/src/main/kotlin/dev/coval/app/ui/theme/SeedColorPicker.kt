package dev.coval.app.ui.theme

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

@Composable
fun SeedColorPickerDialog(
    initialSeed: Color,
    onDismiss: () -> Unit,
    onConfirm: (Color) -> Unit
) {
    val initHsl = remember(initialSeed) { CovalMd3ePalette.toHsl(initialSeed) }
    var hue by remember { mutableFloatStateOf(initHsl.h) }
    var sat by remember { mutableFloatStateOf(initHsl.s.coerceIn(0.20f, 1f)) }
    var lig by remember { mutableFloatStateOf(initHsl.l.coerceIn(0.20f, 0.80f)) }

    val candidate = CovalMd3ePalette.fromHsl(hue, sat, lig)
    val hexText = CovalMd3ePalette.toHex(candidate)
    var hexInput by remember(hexText) { mutableStateOf(hexText) }
    val rejectReason = CovalMd3ePalette.contrastRejectionReason(candidate)
    val previewScheme = remember(candidate) { CovalMd3ePalette.generateColorScheme(candidate, darkTheme = false) }

    val rainbowBrush = remember {
        Brush.horizontalGradient(
            listOf(
                Color(0xFFFF0000), Color(0xFFFFFF00), Color(0xFF00FF00),
                Color(0xFF00FFFF), Color(0xFF0000FF), Color(0xFFFF00FF), Color(0xFFFF0000)
            )
        )
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("自定义种子色 (MD3E)") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(52.dp)
                            .clip(CircleShape)
                            .background(candidate)
                            .border(2.dp, MaterialTheme.colorScheme.outlineVariant, CircleShape)
                    )
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(hexText, style = MaterialTheme.typography.titleMedium)
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf(previewScheme.primary, previewScheme.primaryContainer, previewScheme.secondary, previewScheme.tertiary).forEach { swatch ->
                                Box(modifier = Modifier.size(18.dp).clip(CircleShape).background(swatch))
                            }
                        }
                    }
                }

                if (rejectReason != null) {
                    Surface(shape = RoundedCornerShape(12.dp), color = MaterialTheme.colorScheme.errorContainer) {
                        Text(
                            text = rejectReason,
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 6.dp)
                        )
                    }
                } else {
                    Text(
                        text = "✓ 已通过对比度无障碍校验，将实时生成全应用明暗配色",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                }

                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text("色相 (${hue.toInt()}°)", style = MaterialTheme.typography.labelMedium)
                    Box(modifier = Modifier.fillMaxWidth().height(10.dp).clip(RoundedCornerShape(5.dp)).background(rainbowBrush))
                    Slider(value = hue, onValueChange = { hue = it }, valueRange = 0f..360f)
                }

                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text("饱和度 (${(sat * 100).toInt()}%)", style = MaterialTheme.typography.labelMedium)
                    Slider(value = sat, onValueChange = { sat = it }, valueRange = 0.16f..1.0f)
                }

                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text("明度 (${(lig * 100).toInt()}%)", style = MaterialTheme.typography.labelMedium)
                    Slider(value = lig, onValueChange = { lig = it }, valueRange = 0.15f..0.85f)
                }

                OutlinedTextField(
                    value = hexInput,
                    onValueChange = { raw ->
                        hexInput = raw.take(7)
                        CovalMd3ePalette.parseHex(raw)?.let { parsed ->
                            val p = CovalMd3ePalette.toHsl(parsed)
                            hue = p.h; sat = p.s; lig = p.l
                        }
                    },
                    label = { Text("HEX 色值（如 #3B82F6）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { onConfirm(candidate) },
                enabled = rejectReason == null
            ) {
                Text("应用配色")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        }
    )
}
