package zeroproofly.wallet

import android.app.Activity
import android.app.Application
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.serialization.json.put
import org.multipaz.context.initializeApplication
import org.multipaz.presentment.PresentmentCanceledException

/** What the screen shows. */
sealed interface Screen {
    val title: String

    data class Home(val held: List<Held>) : Screen { override val title = "Your facts" }
    data class Busy(override val title: String) : Screen
    data class Collect(val issuer: String, val askCode: Boolean, val wasWrong: Boolean, val answer: CompletableDeferred<String?>) : Screen { override val title = "Collect from $issuer?" }
    data class Share(val site: String, val facts: List<Held>, val answer: CompletableDeferred<Boolean>) : Screen { override val title = "$site asks you" }
    data class Done(override val title: String, val text: String, val next: String? = null) : Screen
}

class WalletApp : Application() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val wallet = scope.async(start = CoroutineStart.LAZY) { Wallet.open(this@WalletApp) }
    private var job: Job? = null
    val screen = MutableStateFlow<Screen>(Screen.Busy("Opening"))

    override fun onCreate() {
        super.onCreate()
        initializeApplication(this)
        TestLog.open(this)
    }

    fun home() = start { screen.value = Screen.Home(wallet.await().held()) }

    fun open(link: Uri) = start {
        when (link.scheme) {
            "openid-credential-offer" -> collect(Offer(link.toString()))
            "openid4vp" -> present(link.toString())
            else -> error("Unknown link")
        }
    }

    /** One thing at a time. A new link takes the place of what was open. */
    private fun start(block: suspend () -> Unit) {
        val last = job
        job = scope.launch {
            last?.cancel()
            last?.join()
            try {
                block()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                val reason = generateSequence<Throwable>(e) { it.cause }.take(8).joinToString(" < ") { "${it.javaClass.simpleName}: ${it.message}" }
                TestLog.write("failed") { put("error", reason) }
                screen.value = Screen.Done("That did not work", reason)
            }
        }
    }

    private suspend fun collect(offer: Offer) {
        suspend fun ask(wasWrong: Boolean): String? {
            val answer = CompletableDeferred<String?>()
            screen.value = Screen.Collect(offer.issuer, offer.needsCode, wasWrong, answer)
            return answer.await()?.also { screen.value = Screen.Busy("Collecting from ${offer.issuer}") }
        }
        // Nothing is fetched before the owner agrees.
        var first: String? = ask(wasWrong = false) ?: return declined("Nothing was collected.")
        val held = try {
            wallet.await().collect(offer) { retry -> if (retry) ask(wasWrong = true) else first.also { first = null } }
        } catch (_: CancellationException) {
            currentCoroutineContext().ensureActive() // A new link stopped this, not the owner.
            return declined("Nothing was collected.")
        }
        screen.value = Screen.Done("Collected", "${held.fact}, from ${held.issuer}")
    }

    private suspend fun present(link: String) {
        screen.value = Screen.Busy("Reading the request")
        var site = ""
        var back: String? = null
        val next = try {
            wallet.await().present(link, ask = { host, facts ->
                site = host
                val answer = CompletableDeferred<Boolean>()
                screen.value = Screen.Share(host, facts, answer)
                answer.await().also {
                    TestLog.write("answered")
                    screen.value = Screen.Busy(if (it) "Making a proof for $host" else "Telling $host")
                }
            }, refused = { back = it })
        } catch (_: PresentmentCanceledException) {
            return declined("$site learns only that you refused.", back)
        }
        TestLog.write("sent") { put("next", next) }
        screen.value = Screen.Done("Proof sent", "$site can now check it.", next)
    }

    private fun declined(text: String, next: String? = null) {
        TestLog.write("declined") { put("next", next) }
        screen.value = Screen.Done("You said no", text, next)
    }
}

class MainActivity : Activity() {
    private val app get() = application as WalletApp
    private val scope = MainScope()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        scope.launch { app.screen.collect(::show) }
        if (savedInstanceState == null) handle(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    private fun handle(intent: Intent) {
        val link = intent.data
        // An old link from the list of recent apps is not a new request.
        if (link != null && intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY == 0) app.open(link)
        else if (app.screen.value is Screen.Busy) app.home()
    }

    private fun show(screen: Screen) {
        val page = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(64, 160, 64, 64) }
        fun text(value: String, size: Float) = page.addView(TextView(this).apply { text = value; textSize = size; setPadding(0, 0, 0, 40) })
        fun button(name: String, onClick: (View) -> Unit) = page.addView(Button(this).apply { text = name; isAllCaps = false; textSize = 18f; setOnClickListener(onClick) })

        text("ZeroProofly test wallet. For tests only: never collect a real credential with it.", 14f)
        text(screen.title, 26f)
        when (screen) {
            is Screen.Home -> text(if (screen.held.isEmpty()) "None yet. Open an issuer's offer." else screen.held.joinToString("\n") { "${it.fact}, from ${it.issuer}" }, 18f)
            is Screen.Busy -> Unit
            is Screen.Collect -> {
                if (screen.wasWrong) text("The issuer refused that code, or the offer has ended.", 18f)
                val code = EditText(this).apply { hint = "Code from ${screen.issuer}"; inputType = InputType.TYPE_CLASS_NUMBER }
                if (screen.askCode) page.addView(code)
                button("Collect") { screen.answer.complete(code.text.toString()) }
                button("Cancel") { screen.answer.complete(null) }
            }
            is Screen.Share -> {
                text(screen.facts.joinToString("\n") { "${it.fact}, from ${it.issuer}" }, 20f)
                text("It learns only that this is true, and who says so.", 16f)
                button("Share") { screen.answer.complete(true) }
                button("Refuse") { screen.answer.complete(false) }
            }
            is Screen.Done -> {
                text(screen.text, 18f)
                screen.next?.let { next -> button("Back to the site") { follow(next) } }
                button("Close") { app.home() }
            }
        }
        setContentView(ScrollView(this).apply { addView(page) })
        TestLog.write("screen") { put("title", screen.title) }
    }

    private fun follow(link: String) = try {
        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(link)))
    } catch (_: ActivityNotFoundException) {
        Toast.makeText(this, "No browser", Toast.LENGTH_LONG).show()
    }
}
