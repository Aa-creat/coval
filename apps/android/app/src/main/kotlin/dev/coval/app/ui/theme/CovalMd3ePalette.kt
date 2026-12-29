package dev.coval.app.ui.theme

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.ui.graphics.Color
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow
import kotlin.math.roundToInt

/**
 * Material 3 Expressive (MD3E) tonal palette generator from any accessible seed color.
 * Computes Hue-preserving Primary/Secondary/Tertiary/Neutral tonal ramps and enforces
 * WCAG 2.1 AA contrast safety (>= 4.5:1 for all foreground/background pairs) while
 * rejecting contrast-impaired seeds.
 */
internal object CovalMd3ePalette {

    private const val WCAG_AA_NORMAL_TEXT = 4.5

    data class Hsl(val h: Float, val s: Float, val l: Float)

    fun toHsl(c: Color): Hsl {
        val r = c.red; val g = c.green; val b = c.blue
        val mx = max(r, max(g, b))
        val mn = min(r, min(g, b))
        val d = mx - mn
        val l = (mx + mn) / 2f
        val s = if (d == 0f) 0f else d / (1f - abs(2f * l - 1f))
        val h = when {
            d == 0f -> 0f
            mx == r -> 60f * (((g - b) / d) % 6f)
            mx == g -> 60f * (((b - r) / d) + 2f)
            else -> 60f * (((r - g) / d) + 4f)
        }.let { if (it < 0f) it + 360f else it }
        return Hsl(h, s.coerceIn(0f, 1f), l.coerceIn(0f, 1f))
    }

    fun fromHsl(h: Float, s: Float, l: Float): Color {
        val hue = ((h % 360f) + 360f) % 360f
        val sat = s.coerceIn(0f, 1f)
        val lig = l.coerceIn(0f, 1f)
        val c = (1f - abs(2f * lig - 1f)) * sat
        val x = c * (1f - abs((hue / 60f) % 2f - 1f))
        val m = lig - c / 2f
        val (r1, g1, b1) = when {
            hue < 60f -> Triple(c, x, 0f)
            hue < 120f -> Triple(x, c, 0f)
            hue < 180f -> Triple(0f, c, x)
            hue < 240f -> Triple(0f, x, c)
            hue < 300f -> Triple(x, 0f, c)
            else -> Triple(c, 0f, x)
        }
        return Color(
            red = ((r1 + m).coerceIn(0f, 1f) * 255f).roundToInt(),
            green = ((g1 + m).coerceIn(0f, 1f) * 255f).roundToInt(),
            blue = ((b1 + m).coerceIn(0f, 1f) * 255f).roundToInt()
        )
    }

    internal fun linearizeSrgb(v: Float): Double =
        if (v <= 0.04045f) v / 12.92 else ((v + 0.055) / 1.055).pow(2.4)

    fun relativeLuminance(c: Color): Double =
        0.2126 * linearizeSrgb(c.red) + 0.7152 * linearizeSrgb(c.green) + 0.0722 * linearizeSrgb(c.blue)

    fun contrastRatio(a: Color, b: Color): Double {
        val la = relativeLuminance(a)
        val lb = relativeLuminance(b)
        val hi = max(la, lb)
        val lo = min(la, lb)
        return (hi + 0.05) / (lo + 0.05)
    }

    /**
     * Rejects contrast-impaired seed colors (near-white, near-black, or washed-out low-chroma grays)
     * that cannot produce legible MD3E accents.
     */
    fun isContrastAccessibleSeed(color: Color): Boolean {
        val hsl = toHsl(color)
        if (hsl.l < 0.14f || hsl.l > 0.86f) return false
        if (hsl.s < 0.16f) return false
        return true
    }

    fun contrastRejectionReason(color: Color): String? {
        val hsl = toHsl(color)
        return when {
            hsl.l < 0.14f -> "颜色过暗，对比度不足，请提高明度"
            hsl.l > 0.86f -> "颜色过亮，对比度不足，请降低明度"
            hsl.s < 0.16f -> "饱和度过低（近灰白/黑），请提高饱和度"
            else -> null
        }
    }

    fun bestOnColor(bg: Color): Color = bestOnColor(bg, Color(0xFF10141A), Color.White)

    private fun bestOnColor(bg: Color, darkCandidate: Color, lightCandidate: Color): Color {
        val cd = contrastRatio(darkCandidate, bg)
        val cl = contrastRatio(lightCandidate, bg)
        val chosen = if (cd >= cl) darkCandidate else lightCandidate
        return ensureMinContrast(chosen, bg, WCAG_AA_NORMAL_TEXT)
    }

    private fun searchLightness(h: Float, s: Float, startL: Float, darken: Boolean, bg: Color, minRatio: Double): Color? {
        val extremeL = if (darken) 0f else 1f
        val extreme = fromHsl(h, s, extremeL)
        if (contrastRatio(extreme, bg) < minRatio) return null
        var lo = if (darken) 0f else startL
        var hi = if (darken) startL else 1f
        var best = extreme
        repeat(24) {
            val mid = (lo + hi) / 2f
            val candidate = fromHsl(h, s, mid)
            if (contrastRatio(candidate, bg) >= minRatio) {
                best = candidate
                if (darken) lo = mid else hi = mid
            } else {
                if (darken) hi = mid else lo = mid
            }
        }
        return best
    }

    private fun ensureMinContrast(fg: Color, bg: Color, minRatio: Double = WCAG_AA_NORMAL_TEXT): Color {
        if (contrastRatio(fg, bg) >= minRatio) return fg
        val hsl = toHsl(fg)
        val preferDarken = relativeLuminance(bg) > 0.179
        searchLightness(hsl.h, hsl.s, hsl.l, preferDarken, bg, minRatio)?.let { return it }
        searchLightness(hsl.h, hsl.s, hsl.l, !preferDarken, bg, minRatio)?.let { return it }
        return if (contrastRatio(Color.Black, bg) >= contrastRatio(Color.White, bg)) Color.Black else Color.White
    }

    private fun ensureMinContrastBoth(fg: Color, bgA: Color, bgB: Color, minRatio: Double = WCAG_AA_NORMAL_TEXT): Color {
        val adjustedA = ensureMinContrast(fg, bgA, minRatio)
        if (contrastRatio(adjustedA, bgB) >= minRatio) return adjustedA
        val adjustedB = ensureMinContrast(adjustedA, bgB, minRatio)
        if (contrastRatio(adjustedB, bgA) >= minRatio && contrastRatio(adjustedB, bgB) >= minRatio) return adjustedB
        val blackMin = min(contrastRatio(Color.Black, bgA), contrastRatio(Color.Black, bgB))
        val whiteMin = min(contrastRatio(Color.White, bgA), contrastRatio(Color.White, bgB))
        return if (blackMin >= whiteMin) Color.Black else Color.White
    }

    fun generateColorScheme(seed: Color, darkTheme: Boolean): ColorScheme {
        val hsl = toHsl(seed)
        val h = hsl.h
        val pSat = hsl.s.coerceIn(0.42f, 0.88f)
        val sHue = (h + 14f) % 360f
        val sSat = (pSat * 0.42f).coerceIn(0.18f, 0.42f)
        val tHue = (h + 62f) % 360f
        val tSat = (pSat * 0.85f).coerceIn(0.45f, 0.85f)
        val nSat = (pSat * 0.12f).coerceIn(0.05f, 0.12f)
        val nvSat = (pSat * 0.22f).coerceIn(0.10f, 0.20f)

        val primaryFixed = fromHsl(h, pSat * 0.85f, 0.89f)
        val primaryFixedDim = fromHsl(h, pSat * 0.85f, 0.80f)
        val onPrimaryFixed = ensureMinContrastBoth(fromHsl(h, pSat, 0.14f), primaryFixed, primaryFixedDim)
        val onPrimaryFixedVariant = ensureMinContrastBoth(fromHsl(h, pSat * 0.85f, 0.28f), primaryFixed, primaryFixedDim)

        val secondaryFixed = fromHsl(sHue, sSat * 0.9f, 0.90f)
        val secondaryFixedDim = fromHsl(sHue, sSat * 0.9f, 0.80f)
        val onSecondaryFixed = ensureMinContrastBoth(fromHsl(sHue, sSat, 0.14f), secondaryFixed, secondaryFixedDim)
        val onSecondaryFixedVariant = ensureMinContrastBoth(fromHsl(sHue, sSat * 0.9f, 0.28f), secondaryFixed, secondaryFixedDim)

        val tertiaryFixed = fromHsl(tHue, tSat * 0.85f, 0.90f)
        val tertiaryFixedDim = fromHsl(tHue, tSat * 0.85f, 0.80f)
        val onTertiaryFixed = ensureMinContrastBoth(fromHsl(tHue, tSat, 0.14f), tertiaryFixed, tertiaryFixedDim)
        val onTertiaryFixedVariant = ensureMinContrastBoth(fromHsl(tHue, tSat * 0.85f, 0.28f), tertiaryFixed, tertiaryFixedDim)

        return if (darkTheme) {
            val primary = fromHsl(h, pSat, 0.78f)
            val primaryContainer = fromHsl(h, pSat * 0.82f, 0.27f)
            val secondary = fromHsl(sHue, sSat, 0.76f)
            val secondaryContainer = fromHsl(sHue, sSat * 0.9f, 0.26f)
            val tertiary = fromHsl(tHue, tSat, 0.78f)
            val tertiaryContainer = fromHsl(tHue, tSat * 0.8f, 0.28f)
            val surface = fromHsl(h, nSat, 0.08f)
            val surfaceVariant = fromHsl(h, nvSat, 0.20f)
            val surfaceContainer = fromHsl(h, nSat, 0.13f)
            val surfaceContainerHighest = fromHsl(h, nSat, 0.22f)
            val inverseSurface = fromHsl(h, nSat, 0.90f)
            val error = Color(0xFFFFB4AB)
            val errorContainer = Color(0xFF93000A)
            darkColorScheme(
                primary = primary,
                onPrimary = bestOnColor(primary, fromHsl(h, pSat, 0.14f), Color.White),
                primaryContainer = primaryContainer,
                onPrimaryContainer = bestOnColor(primaryContainer, Color(0xFF0E1117), fromHsl(h, pSat * 0.8f, 0.92f)),
                secondary = secondary,
                onSecondary = bestOnColor(secondary, fromHsl(sHue, sSat, 0.15f), Color.White),
                secondaryContainer = secondaryContainer,
                onSecondaryContainer = bestOnColor(secondaryContainer, Color(0xFF0E1117), fromHsl(sHue, sSat, 0.90f)),
                tertiary = tertiary,
                onTertiary = bestOnColor(tertiary, fromHsl(tHue, tSat, 0.14f), Color.White),
                tertiaryContainer = tertiaryContainer,
                onTertiaryContainer = bestOnColor(tertiaryContainer, Color(0xFF0E1117), fromHsl(tHue, tSat, 0.92f)),
                error = error,
                onError = ensureMinContrast(Color(0xFF690005), error),
                errorContainer = errorContainer,
                onErrorContainer = ensureMinContrast(Color(0xFFFFDAD6), errorContainer),
                background = surface,
                onBackground = ensureMinContrastBoth(fromHsl(h, nSat, 0.91f), surface, surfaceContainerHighest),
                surface = surface,
                onSurface = ensureMinContrastBoth(fromHsl(h, nSat, 0.91f), surface, surfaceContainerHighest),
                surfaceVariant = surfaceVariant,
                onSurfaceVariant = ensureMinContrastBoth(fromHsl(h, nvSat, 0.78f), surfaceVariant, surfaceContainer),
                surfaceDim = fromHsl(h, nSat, 0.06f),
                surfaceBright = fromHsl(h, nSat, 0.24f),
                surfaceContainerLowest = fromHsl(h, nSat, 0.05f),
                surfaceContainerLow = fromHsl(h, nSat, 0.11f),
                surfaceContainer = surfaceContainer,
                surfaceContainerHigh = fromHsl(h, nSat, 0.17f),
                surfaceContainerHighest = surfaceContainerHighest,
                outline = fromHsl(h, nvSat, 0.56f),
                outlineVariant = fromHsl(h, nvSat, 0.30f),
                scrim = Color.Black,
                inverseSurface = inverseSurface,
                inverseOnSurface = ensureMinContrast(fromHsl(h, nSat, 0.14f), inverseSurface),
                inversePrimary = ensureMinContrast(fromHsl(h, pSat, 0.40f), inverseSurface),
                primaryFixed = primaryFixed,
                primaryFixedDim = primaryFixedDim,
                onPrimaryFixed = onPrimaryFixed,
                onPrimaryFixedVariant = onPrimaryFixedVariant,
                secondaryFixed = secondaryFixed,
                secondaryFixedDim = secondaryFixedDim,
                onSecondaryFixed = onSecondaryFixed,
                onSecondaryFixedVariant = onSecondaryFixedVariant,
                tertiaryFixed = tertiaryFixed,
                tertiaryFixedDim = tertiaryFixedDim,
                onTertiaryFixed = onTertiaryFixed,
                onTertiaryFixedVariant = onTertiaryFixedVariant
            )
        } else {
            val primary = fromHsl(h, pSat, 0.40f)
            val primaryContainer = fromHsl(h, pSat * 0.85f, 0.89f)
            val secondary = fromHsl(sHue, sSat, 0.40f)
            val secondaryContainer = fromHsl(sHue, sSat * 0.9f, 0.90f)
            val tertiary = fromHsl(tHue, tSat, 0.40f)
            val tertiaryContainer = fromHsl(tHue, tSat * 0.85f, 0.90f)
            val surface = fromHsl(h, nSat, 0.98f)
            val surfaceVariant = fromHsl(h, nvSat, 0.90f)
            val surfaceContainer = fromHsl(h, nSat, 0.94f)
            val surfaceContainerHighest = fromHsl(h, nSat, 0.88f)
            val inverseSurface = fromHsl(h, nSat, 0.18f)
            val error = Color(0xFFBA1A1A)
            val errorContainer = Color(0xFFFFDAD6)
            lightColorScheme(
                primary = primary,
                onPrimary = bestOnColor(primary, Color(0xFF10141A), Color.White),
                primaryContainer = primaryContainer,
                onPrimaryContainer = bestOnColor(primaryContainer, fromHsl(h, pSat, 0.14f), Color.White),
                secondary = secondary,
                onSecondary = bestOnColor(secondary, Color(0xFF10141A), Color.White),
                secondaryContainer = secondaryContainer,
                onSecondaryContainer = bestOnColor(secondaryContainer, fromHsl(sHue, sSat, 0.14f), Color.White),
                tertiary = tertiary,
                onTertiary = bestOnColor(tertiary, Color(0xFF10141A), Color.White),
                tertiaryContainer = tertiaryContainer,
                onTertiaryContainer = bestOnColor(tertiaryContainer, fromHsl(tHue, tSat, 0.14f), Color.White),
                error = error,
                onError = ensureMinContrast(Color.White, error),
                errorContainer = errorContainer,
                onErrorContainer = ensureMinContrast(Color(0xFF410002), errorContainer),
                background = surface,
                onBackground = ensureMinContrastBoth(fromHsl(h, nSat, 0.11f), surface, surfaceContainerHighest),
                surface = surface,
                onSurface = ensureMinContrastBoth(fromHsl(h, nSat, 0.11f), surface, surfaceContainerHighest),
                surfaceVariant = surfaceVariant,
                onSurfaceVariant = ensureMinContrastBoth(fromHsl(h, nvSat, 0.30f), surfaceVariant, surfaceContainer),
                surfaceDim = fromHsl(h, nSat, 0.87f),
                surfaceBright = fromHsl(h, nSat, 0.98f),
                surfaceContainerLowest = Color.White,
                surfaceContainerLow = fromHsl(h, nSat, 0.96f),
                surfaceContainer = surfaceContainer,
                surfaceContainerHigh = fromHsl(h, nSat, 0.91f),
                surfaceContainerHighest = surfaceContainerHighest,
                outline = fromHsl(h, nvSat, 0.46f),
                outlineVariant = fromHsl(h, nvSat, 0.78f),
                scrim = Color.Black,
                inverseSurface = inverseSurface,
                inverseOnSurface = ensureMinContrast(fromHsl(h, nSat, 0.94f), inverseSurface),
                inversePrimary = ensureMinContrast(fromHsl(h, pSat, 0.78f), inverseSurface),
                primaryFixed = primaryFixed,
                primaryFixedDim = primaryFixedDim,
                onPrimaryFixed = onPrimaryFixed,
                onPrimaryFixedVariant = onPrimaryFixedVariant,
                secondaryFixed = secondaryFixed,
                secondaryFixedDim = secondaryFixedDim,
                onSecondaryFixed = onSecondaryFixed,
                onSecondaryFixedVariant = onSecondaryFixedVariant,
                tertiaryFixed = tertiaryFixed,
                tertiaryFixedDim = tertiaryFixedDim,
                onTertiaryFixed = onTertiaryFixed,
                onTertiaryFixedVariant = onTertiaryFixedVariant
            )
        }
    }

    fun toHex(color: Color): String {
        val r = (color.red * 255f).roundToInt().coerceIn(0, 255)
        val g = (color.green * 255f).roundToInt().coerceIn(0, 255)
        val b = (color.blue * 255f).roundToInt().coerceIn(0, 255)
        return String.format("#%02X%02X%02X", r, g, b)
    }

    fun parseHex(raw: String): Color? {
        val clean = raw.trim().removePrefix("#")
        if (clean.length != 6) return null
        val rgb = clean.toLongOrNull(16) ?: return null
        return Color((0xFF000000L or rgb).toInt())
    }
}
