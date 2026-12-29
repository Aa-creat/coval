package dev.coval.app.ui.theme

import android.content.Context
import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

data class SeedColorOption(
    val id: String,
    val label: String,
    val seed: Color
)

data class ThemePreference(
    val useDynamicColor: Boolean,
    val seedId: String
)

object CovalThemeStore {
    private const val PREF_NAME = "coval_theme_prefs"
    private const val KEY_DYNAMIC = "use_dynamic_color"
    private const val KEY_SEED_ID = "seed_color_id"

    val seedOptions: List<SeedColorOption> = listOf(
        SeedColorOption("cobalt", "星海蓝", Color(0xFF2563EB)),
        SeedColorOption("moss", "苔藓绿", Color(0xFF2E7D32)),
        SeedColorOption("coral", "珊瑚橙", Color(0xFFD84315)),
        SeedColorOption("iris", "暮光紫", Color(0xFF6750A4)),
        SeedColorOption("amber", "琥珀金", Color(0xFFB26A00)),
        SeedColorOption("rose", "玫瑰红", Color(0xFFC2185B))
    )

    fun load(context: Context): ThemePreference {
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val useDynamic = prefs.getBoolean(KEY_DYNAMIC, true)
        val seedId = prefs.getString(KEY_SEED_ID, seedOptions.first().id) ?: seedOptions.first().id
        return ThemePreference(useDynamic, seedId)
    }

    fun save(context: Context, pref: ThemePreference) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_DYNAMIC, pref.useDynamicColor)
            .putString(KEY_SEED_ID, pref.seedId)
            .apply()
    }

    fun resolveSeedColor(seedId: String): Color {
        if (seedId.startsWith("custom:", ignoreCase = true)) {
            val parsed = CovalMd3ePalette.parseHex(seedId.removePrefix("custom:"))
            if (parsed != null && CovalMd3ePalette.isContrastAccessibleSeed(parsed)) return parsed
        }
        return seedOptions.firstOrNull { it.id == seedId }?.seed ?: seedOptions.first().seed
    }

    fun isCustomSeed(seedId: String): Boolean = seedId.startsWith("custom:", ignoreCase = true)
}

internal val CovalShapes = Shapes(
    extraSmall = RoundedCornerShape(4.dp),
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(16.dp),
    extraLarge = RoundedCornerShape(28.dp)
)

internal val CovalTypography = Typography(
    displayLarge = TextStyle(fontSize = 57.sp, lineHeight = 64.sp, letterSpacing = (-0.25).sp, fontWeight = FontWeight.Normal),
    displayMedium = TextStyle(fontSize = 45.sp, lineHeight = 52.sp, fontWeight = FontWeight.Normal),
    displaySmall = TextStyle(fontSize = 36.sp, lineHeight = 44.sp, fontWeight = FontWeight.Normal),
    headlineLarge = TextStyle(fontSize = 32.sp, lineHeight = 40.sp, fontWeight = FontWeight.Bold),
    headlineMedium = TextStyle(fontSize = 28.sp, lineHeight = 36.sp, fontWeight = FontWeight.Bold),
    headlineSmall = TextStyle(fontSize = 24.sp, lineHeight = 32.sp, fontWeight = FontWeight.SemiBold),
    titleLarge = TextStyle(fontSize = 22.sp, lineHeight = 28.sp, fontWeight = FontWeight.SemiBold),
    titleMedium = TextStyle(fontSize = 16.sp, lineHeight = 24.sp, letterSpacing = 0.15.sp, fontWeight = FontWeight.SemiBold),
    titleSmall = TextStyle(fontSize = 14.sp, lineHeight = 20.sp, letterSpacing = 0.1.sp, fontWeight = FontWeight.Medium),
    bodyLarge = TextStyle(fontSize = 16.sp, lineHeight = 24.sp, letterSpacing = 0.5.sp, fontWeight = FontWeight.Normal),
    bodyMedium = TextStyle(fontSize = 14.sp, lineHeight = 20.sp, letterSpacing = 0.25.sp, fontWeight = FontWeight.Normal),
    bodySmall = TextStyle(fontSize = 12.sp, lineHeight = 16.sp, letterSpacing = 0.4.sp, fontWeight = FontWeight.Normal),
    labelLarge = TextStyle(fontSize = 14.sp, lineHeight = 20.sp, letterSpacing = 0.1.sp, fontWeight = FontWeight.SemiBold),
    labelMedium = TextStyle(fontSize = 12.sp, lineHeight = 16.sp, letterSpacing = 0.5.sp, fontWeight = FontWeight.Medium),
    labelSmall = TextStyle(fontSize = 11.sp, lineHeight = 16.sp, letterSpacing = 0.5.sp, fontWeight = FontWeight.Medium)
)

fun generateSeedColorScheme(seed: Color, darkTheme: Boolean): ColorScheme =
    CovalMd3ePalette.generateColorScheme(seed, darkTheme)

@Composable
fun CovalTheme(
    preference: ThemePreference,
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val colorScheme = when {
        preference.useDynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        else -> {
            val seed = CovalThemeStore.resolveSeedColor(preference.seedId)
            generateSeedColorScheme(seed, darkTheme)
        }
    }

    MaterialTheme(
        colorScheme = colorScheme,
        shapes = CovalShapes,
        typography = CovalTypography,
        content = content
    )
}
