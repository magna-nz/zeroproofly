package zeroproofly.wallet

import android.content.Context
import android.os.SystemClock
import java.io.File
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** What the test on the computer reads with `adb`, one JSON object on each line. Only in the test build. A real wallet never writes this down. */
object TestLog {
    private lateinit var file: File

    fun open(context: Context) {
        file = File(context.filesDir, "test.jsonl")
    }

    @Synchronized
    fun write(event: String, more: JsonObjectBuilder.() -> Unit = {}) {
        if (BuildConfig.DEBUG) file.appendText(buildJsonObject { put("event", event); put("at", SystemClock.elapsedRealtime()); more() }.toString() + "\n")
    }
}
