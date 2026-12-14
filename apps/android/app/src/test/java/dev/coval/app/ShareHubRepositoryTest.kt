package dev.coval.app

import dev.coval.app.sync.ShareHubKind
import dev.coval.app.sync.ShareHubRepository
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class ShareHubRepositoryTest {
    @Test
    fun stagesDeduplicatesAndEvictsOldestEntries() {
        var now = 100L
        val repo = ShareHubRepository(maxItems = 2, nowMs = { now++ })

        assertNull(repo.stageText("   "))
        val first = repo.stageText("https://github.com/Aa-creat/coval", "Repo")
        assertNotNull(first)
        // Duplicate text returns existing without growing queue
        val dup = repo.stageText("https://github.com/Aa-creat/coval", "Repo")
        assertEquals(first?.id, dup?.id)
        assertEquals(1, repo.items.value.size)

        repo.stageUri("content://media/external/images/1", "shot.png", "image/png", 4096)
        assertEquals(ShareHubKind.IMAGE, repo.items.value.first().kind)
        assertEquals(2, repo.items.value.size)

        // Adding a 3rd item evicts oldest to stay bounded at maxItems=2
        repo.stageText("Third item")
        assertEquals(2, repo.items.value.size)
        assertEquals("Third item", repo.items.value.first().textContent)
    }
}
