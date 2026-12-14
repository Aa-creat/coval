package dev.coval.app.ui

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext

private val CovalDarkColors = darkColorScheme(
    primary = Color(0xFF60A5FA),
    onPrimary = Color(0xFF0A192F),
    primaryContainer = Color(0xFF1D3B68),
    onPrimaryContainer = Color(0xFFDCEBFF),
    secondary = Color(0xFF34D399),
    onSecondary = Color(0xFF06281E),
    secondaryContainer = Color(0xFF0F3D2E),
    onSecondaryContainer = Color(0xFFCFFAEA),
    tertiary = Color(0xFFFBBF24),
    onTertiary = Color(0xFF2E1E00),
    background = Color(0xFF0C1017),
    onBackground = Color(0xFFEEF3FB),
    surface = Color(0xFF141A24),
    onSurface = Color(0xFFEEF3FB),
    surfaceVariant = Color(0xFF1B2331),
    onSurfaceVariant = Color(0xFF93A3BA),
    outline = Color(0xFF2D394D),
)

private val CovalLightColors = lightColorScheme(
    primary = Color(0xFF1D6FEB),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFDCEBFF),
    onPrimaryContainer = Color(0xFF0A254D),
    secondary = Color(0xFF059669),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFD1FAE5),
    onSecondaryContainer = Color(0xFF064E3B),
    tertiary = Color(0xFFB45309),
    onTertiary = Color(0xFFFFFFFF),
    background = Color(0xFFF4F7FB),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFE9EFF7),
    onSurfaceVariant = Color(0xFF52627A),
    outline = Color(0xFFCBD5E1),
)

@Composable
fun CovalTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = true,
    content: @Composable () -> Unit,
) {
    val context = LocalContext.current
    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> CovalDarkColors
        else -> CovalLightColors
    }

    MaterialTheme(
        colorScheme = colorScheme,
        content = content,
    )
}
