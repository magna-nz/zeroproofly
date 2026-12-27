package zeroproofly.wallet

import android.os.SystemClock
import java.io.File
import kotlin.concurrent.thread
import kotlin.time.Instant
import kotlinx.serialization.json.put
import org.multipaz.cbor.DataItem
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.mdoc.zkp.ZkSystem
import org.multipaz.mdoc.zkp.ZkSystemSpec

/** Measures how long each proof takes, and how much memory the app uses meanwhile. */
class MeasuredProofs(private val inner: ZkSystem) : ZkSystem by inner {
    override fun generateProof(zkSystemSpec: ZkSystemSpec, document: MdocDocument, sessionTranscript: DataItem, timestamp: Instant): ZkDocument {
        val before = memoryKb()
        var most = before
        val sampler = thread {
            try {
                while (true) {
                    most = maxOf(most, memoryKb())
                    Thread.sleep(10)
                }
            } catch (_: InterruptedException) {
            }
        }
        val began = SystemClock.elapsedRealtime()
        try {
            return inner.generateProof(zkSystemSpec, document, sessionTranscript, timestamp)
        } finally {
            val took = SystemClock.elapsedRealtime() - began
            sampler.interrupt()
            sampler.join()
            TestLog.write("proof") {
                put("system", zkSystemSpec.id)
                put("ms", took)
                put("memoryBeforeKb", before)
                put("memoryMostKb", most)
            }
        }
    }

    /** The app's memory that is in RAM now, parts that it shares with other apps included. */
    private fun memoryKb(): Long =
        File("/proc/self/status").useLines { lines -> lines.first { it.startsWith("VmRSS:") } }.filter(Char::isDigit).toLong()
}
