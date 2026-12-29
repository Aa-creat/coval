package dev.coval.app

import androidx.compose.animation.core.SpringSpec
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.coval.app.ui.theme.CovalMotion
import dev.coval.app.ui.theme.CovalShapeTokens
import dev.coval.app.ui.theme.CovalShapes
import dev.coval.app.ui.theme.CovalTypography
import dev.coval.app.ui.theme.CovalWindowWidthClass
import dev.coval.app.ui.theme.emphasized
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CovalM3eTokensTest {

    @Test
    fun windowWidthClassMatchesM3eFiveTierBreakpoints() {
        assertEquals(CovalWindowWidthClass.COMPACT, CovalWindowWidthClass.fromWidthDp(360f))
        assertEquals(CovalWindowWidthClass.COMPACT, CovalWindowWidthClass.fromWidthDp(599.9f))
        assertEquals(CovalWindowWidthClass.MEDIUM, CovalWindowWidthClass.fromWidthDp(600f))
        assertEquals(CovalWindowWidthClass.MEDIUM, CovalWindowWidthClass.fromWidthDp(839.9f))
        assertEquals(CovalWindowWidthClass.EXPANDED, CovalWindowWidthClass.fromWidthDp(840f))
        assertEquals(CovalWindowWidthClass.EXPANDED, CovalWindowWidthClass.fromWidthDp(1199.9f))
        assertEquals(CovalWindowWidthClass.LARGE, CovalWindowWidthClass.fromWidthDp(1200f))
        assertEquals(CovalWindowWidthClass.LARGE, CovalWindowWidthClass.fromWidthDp(1599.9f))
        assertEquals(CovalWindowWidthClass.EXTRA_LARGE, CovalWindowWidthClass.fromWidthDp(1600f))
        assertEquals(CovalWindowWidthClass.EXTRA_LARGE, CovalWindowWidthClass.fromWidthDp(1920f))
    }

    @Test
    fun windowWidthClassNavigationAndPaneHelpersAlignWithM3e() {
        assertFalse(CovalWindowWidthClass.COMPACT.usesNavigationRail)
        assertFalse(CovalWindowWidthClass.COMPACT.usesExpandedNavigationRail)
        assertFalse(CovalWindowWidthClass.COMPACT.usesTwoPaneDevices)
        assertEquals(16.dp, CovalWindowWidthClass.COMPACT.horizontalMarginDp)

        assertTrue(CovalWindowWidthClass.MEDIUM.usesNavigationRail)
        assertFalse(CovalWindowWidthClass.MEDIUM.usesExpandedNavigationRail)
        assertFalse(CovalWindowWidthClass.MEDIUM.usesTwoPaneDevices)
        assertEquals(24.dp, CovalWindowWidthClass.MEDIUM.horizontalMarginDp)

        assertTrue(CovalWindowWidthClass.EXPANDED.usesNavigationRail)
        assertFalse(CovalWindowWidthClass.EXPANDED.usesExpandedNavigationRail)
        assertTrue(CovalWindowWidthClass.EXPANDED.usesTwoPaneDevices)
        assertEquals(1, CovalWindowWidthClass.EXPANDED.devicesPeerColumns)

        assertTrue(CovalWindowWidthClass.LARGE.usesExpandedNavigationRail)
        assertTrue(CovalWindowWidthClass.LARGE.usesTwoPaneDevices)
        assertEquals(2, CovalWindowWidthClass.LARGE.devicesPeerColumns)

        assertTrue(CovalWindowWidthClass.EXTRA_LARGE.usesExpandedNavigationRail)
        assertEquals(2, CovalWindowWidthClass.EXTRA_LARGE.devicesPeerColumns)
    }

    @Test
    fun motionTokensSeparateSpatialOvershootFromZeroOvershootEffects() {
        val fastSpatial = CovalMotion.fastSpatialSpec<Float>() as SpringSpec<Float>
        val defaultSpatial = CovalMotion.defaultSpatialSpec<Float>() as SpringSpec<Float>
        val slowSpatial = CovalMotion.slowSpatialSpec<Float>() as SpringSpec<Float>
        val fastEffects = CovalMotion.fastEffectsSpec<Float>() as SpringSpec<Float>
        val defaultEffects = CovalMotion.defaultEffectsSpec<Float>() as SpringSpec<Float>
        val slowEffects = CovalMotion.slowEffectsSpec<Float>() as SpringSpec<Float>

        assertTrue("Spatial spring should allow controlled overshoot", fastSpatial.dampingRatio < 1.0f)
        assertTrue("Spatial spring should allow controlled overshoot", defaultSpatial.dampingRatio < 1.0f)
        assertTrue("Spatial spring should allow controlled overshoot", slowSpatial.dampingRatio < 1.0f)
        assertTrue(fastSpatial.stiffness > defaultSpatial.stiffness)
        assertTrue(defaultSpatial.stiffness > slowSpatial.stiffness)
        assertEquals(1.0f, fastEffects.dampingRatio, 1e-6f)
        assertEquals(1.0f, defaultEffects.dampingRatio, 1e-6f)
        assertEquals(1.0f, slowEffects.dampingRatio, 1e-6f)
        assertTrue(fastEffects.stiffness > defaultEffects.stiffness)
        assertTrue(defaultEffects.stiffness > slowEffects.stiffness)
    }

    @Test
    fun typographyCoversAllFifteenM3eBaselineStylesAndEmphasizedHelper() {
        assertEquals(57.sp, CovalTypography.displayLarge.fontSize)
        assertEquals(45.sp, CovalTypography.displayMedium.fontSize)
        assertEquals(36.sp, CovalTypography.displaySmall.fontSize)
        assertEquals(32.sp, CovalTypography.headlineLarge.fontSize)
        assertEquals(28.sp, CovalTypography.headlineMedium.fontSize)
        assertEquals(24.sp, CovalTypography.headlineSmall.fontSize)
        assertEquals(22.sp, CovalTypography.titleLarge.fontSize)
        assertEquals(16.sp, CovalTypography.titleMedium.fontSize)
        assertEquals(14.sp, CovalTypography.titleSmall.fontSize)
        assertEquals(16.sp, CovalTypography.bodyLarge.fontSize)
        assertEquals(14.sp, CovalTypography.bodyMedium.fontSize)
        assertEquals(12.sp, CovalTypography.bodySmall.fontSize)
        assertEquals(14.sp, CovalTypography.labelLarge.fontSize)
        assertEquals(12.sp, CovalTypography.labelMedium.fontSize)
        assertEquals(11.sp, CovalTypography.labelSmall.fontSize)

        assertEquals(FontWeight.Medium, CovalTypography.bodyLarge.emphasized().fontWeight)
        assertEquals(FontWeight.Bold, CovalTypography.titleLarge.emphasized().fontWeight)
    }

    @Test
    fun shapesMatchM3eCornerScale() {
        assertEquals(androidx.compose.foundation.shape.RoundedCornerShape(4.dp), CovalShapes.extraSmall)
        assertEquals(androidx.compose.foundation.shape.RoundedCornerShape(8.dp), CovalShapes.small)
        assertEquals(androidx.compose.foundation.shape.RoundedCornerShape(12.dp), CovalShapes.medium)
        assertEquals(androidx.compose.foundation.shape.RoundedCornerShape(16.dp), CovalShapes.large)
        assertEquals(androidx.compose.foundation.shape.RoundedCornerShape(28.dp), CovalShapes.extraLarge)
        assertEquals(androidx.compose.foundation.shape.RoundedCornerShape(20.dp), CovalShapeTokens.LargeIncreased)
    }
}
