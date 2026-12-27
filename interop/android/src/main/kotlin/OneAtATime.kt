package zeroproofly.wallet

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** A new job stops the last one, and starts when that has ended. Use it from one thread. */
class OneAtATime(private val scope: CoroutineScope) {
    private val turn = Mutex()
    private var job: Job? = null

    fun start(block: suspend () -> Unit) {
        job?.cancel() // Here and not in the new job, which may itself be stopped before it begins.
        job = scope.launch { turn.withLock { block() } }
    }
}
