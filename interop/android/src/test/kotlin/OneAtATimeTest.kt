package zeroproofly.wallet

import kotlin.coroutines.CoroutineContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.awaitCancellation

class OneAtATimeTest {
    /** Starts nothing until it is told to, and then the newest first. With several threads the order is not certain either. */
    private class Later : CoroutineDispatcher() {
        private val waiting = ArrayDeque<Runnable>()
        override fun dispatch(context: CoroutineContext, block: Runnable) = waiting.addLast(block)
        fun run() { while (waiting.isNotEmpty()) waiting.removeLast().run() }
    }

    @Test
    fun `the newest link stops the first, also when the second never began`() {
        val later = Later()
        val jobs = OneAtATime(CoroutineScope(later))
        val seen = mutableListOf<String>()
        jobs.start { try { seen += "first"; awaitCancellation() } finally { seen += "first ended" } }
        later.run()
        jobs.start { seen += "second" }
        jobs.start { seen += "third" }
        later.run()
        assertEquals(listOf("first", "first ended", "third"), seen)
    }
}
