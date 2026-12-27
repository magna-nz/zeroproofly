package zeroproofly.wallet

import io.ktor.client.HttpClient
import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.HttpClientEngineFactory
import io.ktor.client.engine.okhttp.OkHttp
import io.ktor.client.engine.okhttp.OkHttpConfig
import io.ktor.client.plugins.HttpTimeout
import java.net.InetAddress
import java.util.concurrent.TimeUnit
import okhttp3.Dns

/**
 * Ktor's OkHttp engine, with Android's own certificate checks. res/xml/network.xml says who is trusted.
 *
 * In the test build the names under .example lead to this phone, and `adb reverse` carries the connection to the computer.
 * The certificate must still be right for the name.
 */
object Net : HttpClientEngineFactory<OkHttpConfig> {
    private object TestNames : Dns {
        override fun lookup(hostname: String): List<InetAddress> =
            if (hostname.endsWith(".example")) listOf(InetAddress.getByAddress(hostname, byteArrayOf(127, 0, 0, 1))) else Dns.SYSTEM.lookup(hostname)
    }

    override fun create(block: OkHttpConfig.() -> Unit): HttpClientEngine = OkHttp.create {
        config {
            followRedirects(false)
            readTimeout(1, TimeUnit.MINUTES) // A site may take 10 seconds for a check, which is also when OkHttp gives up by itself.
            if (BuildConfig.DEBUG) dns(TestNames)
        }
        block()
    }

    fun client(): HttpClient = HttpClient(this) {
        followRedirects = false
        install(HttpTimeout) { requestTimeoutMillis = 60_000 }
    }
}
