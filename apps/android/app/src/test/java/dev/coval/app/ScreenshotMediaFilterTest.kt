package dev.coval.app

import dev.coval.app.sync.ScreenshotMediaFilter
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScreenshotMediaFilterTest {
    @Test
    fun detectsScreenshotsSkipsPendingAndDeduplicatesWithinWindow() {
        var clock = 10_000L
        val filter = ScreenshotMediaFilter(dedupWindowMs = 10_000L, nowMs = { clock })

        // Pending write must be ignored until MediaStore commits the file
        assertFalse(
            filter.accept(
                mediaKey = "content://media/external/images/media/101",
                displayName = "Screenshot_20261213_1045.png",
                relativePath = "Pictures/Screenshots/",
                isPending = true,
            ),
        )

        // First committed screenshot is accepted
        assertTrue(
            filter.accept(
                mediaKey = "content://media/external/images/media/101",
                displayName = "Screenshot_20261213_1045.png",
                relativePath = "Pictures/Screenshots/",
                isPending = false,
            ),
        )

        // Repeated MediaStore callback within dedup window is suppressed
        clock += 2_000L
        assertFalse(
            filter.accept(
                mediaKey = "content://media/external/images/media/101",
                displayName = "Screenshot_20261213_1045.png",
                relativePath = "Pictures/Screenshots/",
                isPending = false,
            ),
        )

        // Non-screenshot camera photo is ignored by default screenshot-only filter
        assertFalse(
            filter.accept(
                mediaKey = "content://media/external/images/media/102",
                displayName = "IMG_20261213_1046.jpg",
                relativePath = "DCIM/Camera/",
                isPending = false,
            ),
        )

        // Chinese OEM screenshot folder is recognized
        assertTrue(
            filter.accept(
                mediaKey = "content://media/external/images/media/103",
                displayName = "截屏_20261213.png",
                relativePath = "DCIM/Screenshots/",
                isPending = false,
            ),
        )
    }
}
