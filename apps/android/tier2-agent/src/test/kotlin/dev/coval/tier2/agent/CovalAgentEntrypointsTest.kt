package dev.coval.tier2.agent

import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Modifier

class CovalAgentEntrypointsTest {
    @Test
    fun entrypointsExposeStaticJvmMainAndRunCleanly() {
        val agentMain = CovalAgentMain::class.java.getDeclaredMethod("main", Array<String>::class.java)
        val watchdogMain = CleanupWatchdogMain::class.java.getDeclaredMethod("main", Array<String>::class.java)

        assertTrue(Modifier.isStatic(agentMain.modifiers))
        assertTrue(Modifier.isPublic(agentMain.modifiers))
        assertTrue(Modifier.isStatic(watchdogMain.modifiers))
        assertTrue(Modifier.isPublic(watchdogMain.modifiers))

        CovalAgentMain.main(emptyArray())
        CleanupWatchdogMain.main(arrayOf("--parent-pid", "1234"))
    }
}
