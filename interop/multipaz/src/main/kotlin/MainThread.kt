package zeroproofly.interop

import java.util.concurrent.Executors
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.MainCoroutineDispatcher
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.internal.MainDispatcherFactory

/** Multipaz's ProvisioningModel needs Dispatchers.Main, which a plain JVM does not have. Found through META-INF/services. */
@OptIn(InternalCoroutinesApi::class)
class MainThreadFactory : MainDispatcherFactory {
    override val loadPriority = 0
    override fun createDispatcher(allFactories: List<MainDispatcherFactory>): MainCoroutineDispatcher = MainThread
}

private object MainThread : MainCoroutineDispatcher() {
    private val thread = Executors.newSingleThreadExecutor { Thread(it, "main-dispatcher").apply { isDaemon = true } }
    override val immediate: MainCoroutineDispatcher get() = this
    override fun dispatch(context: CoroutineContext, block: Runnable) = thread.execute(block)
}
