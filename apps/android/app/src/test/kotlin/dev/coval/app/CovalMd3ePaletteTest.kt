package dev.coval.app

import androidx.compose.ui.graphics.Color
import dev.coval.app.ui.theme.CovalMd3ePalette
import dev.coval.app.ui.theme.CovalThemeStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CovalMd3ePaletteTest {

    private val extraSeeds: List<Pair<String, Color>> = listOf(
        "cyan" to Color(0xFF00BCD4),
        "yellow" to Color(0xFFEAB308),
        "navy" to Color(0xFF1A237E),
        "magenta" to Color(0xFFD81B60)
    )

    @Test
    fun linearizeSrgbUsesStandard04045Threshold() {
        assertEquals(0.04f.toDouble() / 12.92, CovalMd3ePalette.linearizeSrgb(0.04f), 1e-9)
        assertEquals(0.04045f.toDouble() / 12.92, CovalMd3ePalette.linearizeSrgb(0.04045f), 1e-9)
        val above = Math.pow((0.04046f.toDouble() + 0.055) / 1.055, 2.4)
        assertEquals(above, CovalMd3ePalette.linearizeSrgb(0.04046f), 1e-9)
    }

    @Test
    fun allSeedsMeetWcagAaContrastAcrossAll30M3ePairs() {
        val allSeeds = CovalThemeStore.seedOptions.map { it.id to it.seed } + extraSeeds
        for ((name, seed) in allSeeds) {
            for (dark in listOf(false, true)) {
                val scheme = CovalMd3ePalette.generateColorScheme(seed, darkTheme = dark)
                val pairs = listOf(
                    "onSurface/surface" to (scheme.onSurface to scheme.surface),
                    "onSurface/surfaceContainerLowest" to (scheme.onSurface to scheme.surfaceContainerLowest),
                    "onSurface/surfaceContainerLow" to (scheme.onSurface to scheme.surfaceContainerLow),
                    "onSurface/surfaceContainer" to (scheme.onSurface to scheme.surfaceContainer),
                    "onSurface/surfaceContainerHigh" to (scheme.onSurface to scheme.surfaceContainerHigh),
                    "onSurface/surfaceContainerHighest" to (scheme.onSurface to scheme.surfaceContainerHighest),
                    "onSurfaceVariant/surface" to (scheme.onSurfaceVariant to scheme.surface),
                    "onSurfaceVariant/surfaceContainer" to (scheme.onSurfaceVariant to scheme.surfaceContainer),
                    "onPrimary/primary" to (scheme.onPrimary to scheme.primary),
                    "onPrimaryContainer/primaryContainer" to (scheme.onPrimaryContainer to scheme.primaryContainer),
                    "onPrimaryFixed/primaryFixed" to (scheme.onPrimaryFixed to scheme.primaryFixed),
                    "onPrimaryFixed/primaryFixedDim" to (scheme.onPrimaryFixed to scheme.primaryFixedDim),
                    "onPrimaryFixedVariant/primaryFixed" to (scheme.onPrimaryFixedVariant to scheme.primaryFixed),
                    "onPrimaryFixedVariant/primaryFixedDim" to (scheme.onPrimaryFixedVariant to scheme.primaryFixedDim),
                    "onSecondary/secondary" to (scheme.onSecondary to scheme.secondary),
                    "onSecondaryContainer/secondaryContainer" to (scheme.onSecondaryContainer to scheme.secondaryContainer),
                    "onSecondaryFixed/secondaryFixed" to (scheme.onSecondaryFixed to scheme.secondaryFixed),
                    "onSecondaryFixed/secondaryFixedDim" to (scheme.onSecondaryFixed to scheme.secondaryFixedDim),
                    "onSecondaryFixedVariant/secondaryFixed" to (scheme.onSecondaryFixedVariant to scheme.secondaryFixed),
                    "onSecondaryFixedVariant/secondaryFixedDim" to (scheme.onSecondaryFixedVariant to scheme.secondaryFixedDim),
                    "onTertiary/tertiary" to (scheme.onTertiary to scheme.tertiary),
                    "onTertiaryContainer/tertiaryContainer" to (scheme.onTertiaryContainer to scheme.tertiaryContainer),
                    "onTertiaryFixed/tertiaryFixed" to (scheme.onTertiaryFixed to scheme.tertiaryFixed),
                    "onTertiaryFixed/tertiaryFixedDim" to (scheme.onTertiaryFixed to scheme.tertiaryFixedDim),
                    "onTertiaryFixedVariant/tertiaryFixed" to (scheme.onTertiaryFixedVariant to scheme.tertiaryFixed),
                    "onTertiaryFixedVariant/tertiaryFixedDim" to (scheme.onTertiaryFixedVariant to scheme.tertiaryFixedDim),
                    "onError/error" to (scheme.onError to scheme.error),
                    "onErrorContainer/errorContainer" to (scheme.onErrorContainer to scheme.errorContainer),
                    "inverseOnSurface/inverseSurface" to (scheme.inverseOnSurface to scheme.inverseSurface),
                    "inversePrimary/inverseSurface" to (scheme.inversePrimary to scheme.inverseSurface)
                )
                assertEquals(30, pairs.size)
                for ((label, pair) in pairs) {
                    val ratio = CovalMd3ePalette.contrastRatio(pair.first, pair.second)
                    assertTrue(
                        "WCAG AA failed for seed=$name dark=$dark pair=$label ratio=$ratio",
                        ratio >= 4.5
                    )
                }
            }
        }
    }

    @Test
    fun bestOnColorEnsuresReadableSwatchIconContrast() {
        val targets = listOf("black" to Color.Black, "white" to Color.White) +
            CovalThemeStore.seedOptions.map { it.id to it.seed } +
            extraSeeds
        for ((name, seed) in targets) {
            val onColor = CovalMd3ePalette.bestOnColor(seed)
            val ratio = CovalMd3ePalette.contrastRatio(onColor, seed)
            assertTrue("bestOnColor contrast too low for $name: $ratio", ratio >= 4.5)
        }
    }
}
