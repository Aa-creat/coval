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
    fun relativeLuminanceUsesStandard04045Threshold() {
        val sample = Color(0.04f, 0.04f, 0.04f)
        val expected = 0.04 / 12.92
        assertEquals(expected, CovalMd3ePalette.relativeLuminance(sample), 1e-6)
    }

    @Test
    fun allSeedsMeetWcagAaContrastInLightAndDarkModes() {
        val allSeeds = CovalThemeStore.seedOptions.map { it.id to it.seed } + extraSeeds
        for ((name, seed) in allSeeds) {
            for (dark in listOf(false, true)) {
                val scheme = CovalMd3ePalette.generateColorScheme(seed, darkTheme = dark)
                val pairs = listOf(
                    "onPrimary/primary" to (scheme.onPrimary to scheme.primary),
                    "onPrimaryContainer/primaryContainer" to (scheme.onPrimaryContainer to scheme.primaryContainer),
                    "onSecondary/secondary" to (scheme.onSecondary to scheme.secondary),
                    "onSecondaryContainer/secondaryContainer" to (scheme.onSecondaryContainer to scheme.secondaryContainer),
                    "onTertiary/tertiary" to (scheme.onTertiary to scheme.tertiary),
                    "onTertiaryContainer/tertiaryContainer" to (scheme.onTertiaryContainer to scheme.tertiaryContainer),
                    "onError/error" to (scheme.onError to scheme.error),
                    "onErrorContainer/errorContainer" to (scheme.onErrorContainer to scheme.errorContainer),
                    "onBackground/background" to (scheme.onBackground to scheme.background),
                    "onSurface/surface" to (scheme.onSurface to scheme.surface),
                    "onSurfaceVariant/surfaceVariant" to (scheme.onSurfaceVariant to scheme.surfaceVariant),
                    "inverseOnSurface/inverseSurface" to (scheme.inverseOnSurface to scheme.inverseSurface),
                    "inversePrimary/inverseSurface" to (scheme.inversePrimary to scheme.inverseSurface),
                    "onPrimaryFixed/primaryFixed" to (scheme.onPrimaryFixed to scheme.primaryFixed),
                    "onPrimaryFixed/primaryFixedDim" to (scheme.onPrimaryFixed to scheme.primaryFixedDim),
                    "onPrimaryFixedVariant/primaryFixedDim" to (scheme.onPrimaryFixedVariant to scheme.primaryFixedDim),
                    "onSecondaryFixed/secondaryFixed" to (scheme.onSecondaryFixed to scheme.secondaryFixed),
                    "onSecondaryFixed/secondaryFixedDim" to (scheme.onSecondaryFixed to scheme.secondaryFixedDim),
                    "onSecondaryFixedVariant/secondaryFixedDim" to (scheme.onSecondaryFixedVariant to scheme.secondaryFixedDim),
                    "onTertiaryFixed/tertiaryFixed" to (scheme.onTertiaryFixed to scheme.tertiaryFixed),
                    "onTertiaryFixed/tertiaryFixedDim" to (scheme.onTertiaryFixed to scheme.tertiaryFixedDim),
                    "onTertiaryFixedVariant/tertiaryFixedDim" to (scheme.onTertiaryFixedVariant to scheme.tertiaryFixedDim)
                )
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
        for ((name, seed) in extraSeeds) {
            val onColor = CovalMd3ePalette.bestOnColor(seed)
            val ratio = CovalMd3ePalette.contrastRatio(onColor, seed)
            assertTrue("bestOnColor contrast too low for $name: $ratio", ratio >= 4.5)
        }
    }
}
