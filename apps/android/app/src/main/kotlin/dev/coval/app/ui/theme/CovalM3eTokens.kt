package dev.coval.app.ui.theme

import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.spring
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * Material 3 Expressive (Track A) 5-tier Window Width Size Classes:
 * - COMPACT: < 600dp (Bottom Bar, 16dp margin)
 * - MEDIUM: 600..839dp (Collapsed Nav Rail, 24dp margin)
 * - EXPANDED: 840..1199dp (Collapsed Nav Rail, 24dp margin, 2 panes)
 * - LARGE: 1200..1599dp (Expanded Nav Rail, 24dp margin, 2 panes / 2 peer cols)
 * - EXTRA_LARGE: >= 1600dp (Expanded Nav Rail, 24dp margin, 2 panes / 2 peer cols)
 */
enum class CovalWindowWidthClass {
    COMPACT,
    MEDIUM,
    EXPANDED,
    LARGE,
    EXTRA_LARGE;

    val usesNavigationRail: Boolean
        get() = this != COMPACT

    val usesExpandedNavigationRail: Boolean
        get() = this == LARGE || this == EXTRA_LARGE

    val usesTwoPaneDevices: Boolean
        get() = ordinal >= EXPANDED.ordinal

    val devicesPeerColumns: Int
        get() = if (ordinal >= LARGE.ordinal) 2 else 1

    val horizontalMarginDp: Dp
        get() = if (this == COMPACT) 16.dp else 24.dp

    companion object {
        const val MEDIUM_MIN_DP = 600f
        const val EXPANDED_MIN_DP = 840f
        const val LARGE_MIN_DP = 1200f
        const val EXTRA_LARGE_MIN_DP = 1600f

        fun fromWidthDp(widthDp: Float): CovalWindowWidthClass = when {
            widthDp >= EXTRA_LARGE_MIN_DP -> EXTRA_LARGE
            widthDp >= LARGE_MIN_DP -> LARGE
            widthDp >= EXPANDED_MIN_DP -> EXPANDED
            widthDp >= MEDIUM_MIN_DP -> MEDIUM
            else -> COMPACT
        }
    }
}

@Composable
fun rememberWindowWidthClass(): CovalWindowWidthClass {
    val containerWidthPx = LocalWindowInfo.current.containerSize.width
    val density = LocalDensity.current.density
    val widthDp = if (containerWidthPx > 0 && density > 0f) {
        containerWidthPx / density
    } else {
        LocalConfiguration.current.screenWidthDp.toFloat()
    }
    return CovalWindowWidthClass.fromWidthDp(widthDp)
}

/**
 * Material 3 Expressive Motion Physics tokens.
 * - Spatial springs allow slight overshoot for layout/size/position/shape changes.
 * - Effects springs enforce dampingRatio = 1.0f (zero overshoot) for color/opacity/alpha.
 */
object CovalMotion {
    const val FAST_SPATIAL_DAMPING = 0.8f
    const val FAST_SPATIAL_STIFFNESS = 800f
    const val DEFAULT_SPATIAL_DAMPING = 0.8f
    const val DEFAULT_SPATIAL_STIFFNESS = 380f
    const val SLOW_SPATIAL_DAMPING = 0.8f
    const val SLOW_SPATIAL_STIFFNESS = 200f

    const val EFFECTS_DAMPING = Spring.DampingRatioNoBouncy // 1.0f
    const val FAST_EFFECTS_STIFFNESS = 1600f
    const val DEFAULT_EFFECTS_STIFFNESS = 800f
    const val SLOW_EFFECTS_STIFFNESS = 400f

    fun <T> fastSpatialSpec(): FiniteAnimationSpec<T> =
        spring(dampingRatio = FAST_SPATIAL_DAMPING, stiffness = FAST_SPATIAL_STIFFNESS)

    fun <T> defaultSpatialSpec(): FiniteAnimationSpec<T> =
        spring(dampingRatio = DEFAULT_SPATIAL_DAMPING, stiffness = DEFAULT_SPATIAL_STIFFNESS)

    fun <T> slowSpatialSpec(): FiniteAnimationSpec<T> =
        spring(dampingRatio = SLOW_SPATIAL_DAMPING, stiffness = SLOW_SPATIAL_STIFFNESS)

    fun <T> fastEffectsSpec(): FiniteAnimationSpec<T> =
        spring(dampingRatio = EFFECTS_DAMPING, stiffness = FAST_EFFECTS_STIFFNESS)

    fun <T> defaultEffectsSpec(): FiniteAnimationSpec<T> =
        spring(dampingRatio = EFFECTS_DAMPING, stiffness = DEFAULT_EFFECTS_STIFFNESS)

    fun <T> slowEffectsSpec(): FiniteAnimationSpec<T> =
        spring(dampingRatio = EFFECTS_DAMPING, stiffness = SLOW_EFFECTS_STIFFNESS)
}

/**
 * Extended M3E corner radius tokens beyond the 5 MaterialTheme.shapes slots.
 */
object CovalShapeTokens {
    val LargeIncreased = RoundedCornerShape(20.dp)
    val ExtraLargeIncreased = RoundedCornerShape(32.dp)
}

/**
 * Emphasized typography weight helpers (M3E Baseline + Emphasized dual scale).
 */
fun TextStyle.emphasized(): TextStyle = copy(
    fontWeight = when (fontWeight) {
        FontWeight.Normal, null -> FontWeight.Medium
        FontWeight.Medium -> FontWeight.SemiBold
        else -> FontWeight.Bold
    }
)
