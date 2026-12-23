package dev.coval.app.ui.theme

import android.content.Context
import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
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

    fun resolveSeedColor(seedId: String): Color =
        seedOptions.firstOrNull { it.id == seedId }?.seed ?: seedOptions.first().seed
}

private val ExpressiveShapes = Shapes(
    small = RoundedCornerShape(14.dp),
    medium = RoundedCornerShape(22.dp),
    large = RoundedCornerShape(28.dp),
    extraLarge = RoundedCornerShape(32.dp)
)

private val ExpressiveTypography = Typography(
    headlineLarge = TextStyle(fontSize = 32.sp, lineHeight = 38.sp, fontWeight = FontWeight.Bold),
    headlineMedium = TextStyle(fontSize = 26.sp, lineHeight = 32.sp, fontWeight = FontWeight.Bold),
    titleLarge = TextStyle(fontSize = 20.sp, lineHeight = 26.sp, fontWeight = FontWeight.SemiBold),
    titleMedium = TextStyle(fontSize = 16.sp, lineHeight = 22.sp, fontWeight = FontWeight.SemiBold),
    bodyLarge = TextStyle(fontSize = 15.sp, lineHeight = 22.sp, fontWeight = FontWeight.Normal),
    bodyMedium = TextStyle(fontSize = 14.sp, lineHeight = 20.sp, fontWeight = FontWeight.Normal),
    labelLarge = TextStyle(fontSize = 14.sp, lineHeight = 20.sp, fontWeight = FontWeight.SemiBold),
    labelMedium = TextStyle(fontSize = 12.sp, lineHeight = 16.sp, fontWeight = FontWeight.Medium)
)

fun generateSeedColorScheme(seed: Color, darkTheme: Boolean): ColorScheme {
    return if (darkTheme) {
        val primary = lerp(seed, Color.White, 0.42f)
        val primaryContainer = lerp(seed, Color.Black, 0.55f)
        val secondary = lerp(seed, Color(0xFFB0BEC5), 0.55f)
        val secondaryContainer = lerp(seed, Color(0xFF1F242D), 0.72f)
        val surface = lerp(Color(0xFF111318), seed, 0.04f)
        val surfaceVariant = lerp(Color(0xFF1E222B), seed, 0.10f)
        darkColorScheme(
            primary = primary,
            onPrimary = Color(0xFF0A1426),
            primaryContainer = primaryContainer,
            onPrimaryContainer = lerp(seed, Color.White, 0.85f),
            secondary = secondary,
            onSecondary = Color(0xFF151C24),
            secondaryContainer = secondaryContainer,
            onSecondaryContainer = lerp(seed, Color.White, 0.86f),
            background = surface,
            onBackground = Color(0xFFE6E8EE),
            surface = surface,
            onSurface = Color(0xFFE6E8EE),
            surfaceVariant = surfaceVariant,
            onSurfaceVariant = Color(0xFFC2C7D0),
            surfaceContainerLowest = Color(0xFF0C0E13),
            surfaceContainerLow = lerp(Color(0xFF161920), seed, 0.05f),
            surfaceContainer = lerp(Color(0xFF1B1F27), seed, 0.07f),
            surfaceContainerHigh = lerp(Color(0xFF232833), seed, 0.10f),
            surfaceContainerHighest = lerp(Color(0xFF2B313E), seed, 0.13f),
            outlineVariant = lerp(Color(0xFF39404F), seed, 0.14f)
        )
    } else {
        val primary = lerp(seed, Color.Black, 0.08f)
        val primaryContainer = lerp(seed, Color.White, 0.82f)
        val secondary = lerp(seed, Color(0xFF455A64), 0.45f)
        val secondaryContainer = lerp(seed, Color.White, 0.88f)
        val surface = lerp(Color(0xFFFDFCFF), seed, 0.02f)
        val surfaceVariant = lerp(Color(0xFFEEF1F7), seed, 0.07f)
        lightColorScheme(
            primary = primary,
            onPrimary = Color.White,
            primaryContainer = primaryContainer,
            onPrimaryContainer = lerp(seed, Color.Black, 0.65f),
            secondary = secondary,
            onSecondary = Color.White,
            secondaryContainer = secondaryContainer,
            onSecondaryContainer = lerp(seed, Color.Black, 0.60f),
            background = surface,
            onBackground = Color(0xFF191C22),
            surface = surface,
            onSurface = Color(0xFF191C22),
            surfaceVariant = surfaceVariant,
            onSurfaceVariant = Color(0xFF434854),
            surfaceContainerLowest = Color.White,
            surfaceContainerLow = lerp(Color(0xFFF7F9FD), seed, 0.03f),
            surfaceContainer = lerp(Color(0xFFF1F4FA), seed, 0.05f),
            surfaceContainerHigh = lerp(Color(0xFFEAEFF8), seed, 0.07f),
            surfaceContainerHighest = lerp(Color(0xFFE2E8F4), seed, 0.09f),
            outlineVariant = lerp(Color(0xFFC4CAD6), seed, 0.10f)
        )
    }
}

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
        shapes = ExpressiveShapes,
        typography = ExpressiveTypography,
        content = content
    )
}
