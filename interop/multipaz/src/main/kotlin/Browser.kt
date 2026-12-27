package zeroproofly.interop

import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.presentment.PresentmentSource
import org.multipaz.presentment.digitalCredentialsPresentment
import org.multipaz.prompt.JvmPromptModel

/** Stands in for a browser and the phone: gives one of the page's [requests] to Multipaz, with the page's [origin], as Android does. */
suspend fun answerPage(requests: String, protocol: String, origin: String, source: PresentmentSource): JsonObject {
    val request = Json.parseToJsonElement(requests).jsonObject.getValue("requests").jsonArray.map { it.jsonObject }
        .single { it.getValue("protocol").jsonPrimitive.content == protocol }
    val answer = withContext(JvmPromptModel.Builder().build()) {
        digitalCredentialsPresentment(
            protocol = protocol,
            data = request.getValue("data").jsonObject,
            appId = null,
            origin = origin,
            preselectedDocuments = emptyList(),
            source = source,
        )
    }
    return buildJsonObject {
        put("ok", true)
        put("answer", answer)
    }
}
