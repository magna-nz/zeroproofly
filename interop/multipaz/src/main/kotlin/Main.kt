package zeroproofly.interop

import java.io.File
import java.util.Base64
import kotlin.system.exitProcess
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.crypto.Algorithm
import org.multipaz.document.DocumentStore
import org.multipaz.document.buildDocumentStore
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.longfellow.LongfellowZkSystem
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.presentment.uriSchemePresentment
import org.multipaz.prompt.JvmPromptModel
import org.multipaz.prompt.promptModelSilentConsent
import org.multipaz.provisioning.AuthorizationChallenge
import org.multipaz.provisioning.AuthorizationResponse
import org.multipaz.provisioning.CredentialKeyAttestation
import org.multipaz.provisioning.DocumentProvisioningHandler
import org.multipaz.provisioning.DocumentProvisioningSettings
import org.multipaz.provisioning.ProvisioningModel
import org.multipaz.provisioning.openid4vci.OpenID4VCIBackend
import org.multipaz.provisioning.openid4vci.OpenID4VCIClientPreferences
import org.multipaz.securearea.KeyAttestation
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.Logger

private val PREFERENCES = OpenID4VCIClientPreferences(
    clientId = "zeroproofly-interop",
    redirectUrl = "https://wallet.invalid/redirect",
    locales = listOf("en-US"),
    signingAlgorithms = listOf(Algorithm.ESP256),
)

/** The wallet backend that Multipaz asks for attestations. A server that wants one cannot be served. */
private object NoBackend : OpenID4VCIBackend {
    private fun none(): Nothing = error("The server asked for a wallet backend")
    override suspend fun getClientId(): String = PREFERENCES.clientId
    override suspend fun createJwtClientAssertion(authorizationServerIdentifier: String): String = none()
    override suspend fun createJwtWalletAttestation(keyAttestation: KeyAttestation): String = none()
    override suspend fun createJwtKeyAttestation(
        credentialKeyAttestations: List<CredentialKeyAttestation>,
        challenge: String,
        userAuthentication: List<String>?,
        keyStorage: List<String>?,
    ): String = none()
}

private class Wallet(val store: DocumentStore, val secureArea: SecureArea)

/** The file holds private keys in the clear. It is for throwaway test wallets only. */
private suspend fun withWallet(file: File, block: suspend (Wallet) -> JsonObject): JsonObject {
    val storage = if (file.isFile) EphemeralStorage.deserialize(ByteString(file.readBytes())) else EphemeralStorage()
    val secureArea = SoftwareSecureArea.create(storage)
    val store = buildDocumentStore(storage, SecureAreaRepository.Builder().add(secureArea).build()) {}
    val result = try {
        block(Wallet(store, secureArea))
    } catch (e: Exception) {
        buildJsonObject {
            put("ok", false)
            put("error", generateSequence(e as Throwable) { it.cause }.take(8).joinToString(" < ") { "${it.javaClass.simpleName}: ${it.message}" })
        }
    }
    file.writeBytes(storage.serialize().toByteArray())
    val credentials = store.listDocuments().flatMap { it.getCertifiedCredentials() }.filterIsInstance<KeyBoundMdocCredential>()
    val algorithms = credentials.map { secureArea.getKeyInfo(it.alias).algorithm.name }
    // What the trial looks for in the answers. A real wallet never shows this.
    return JsonObject(result + buildJsonObject {
        putJsonArray("credentials") {
            for ((credential, algorithm) in credentials.zip(algorithms)) {
                addJsonObject {
                    put("docType", credential.docType)
                    put("algorithm", algorithm)
                    put("uses", credential.usageCount)
                    put("issuerSigned", Base64.getEncoder().encodeToString(credential.issuerProvidedData.toByteArray()))
                }
            }
        }
    })
}

private suspend fun collect(offer: String, txCode: String?, wallet: Wallet, engine: Engine): JsonObject {
    val model = ProvisioningModel(
        documentProvisioningHandler = DocumentProvisioningHandler(
            secureArea = wallet.secureArea,
            documentStore = wallet.store,
            defaultDocumentProvisioningSettings = DocumentProvisioningSettings(requestUserAuth = false),
        ),
        httpClient = engine.client(),
        promptModel = JvmPromptModel.Builder().build(),
        authorizationSecureArea = wallet.secureArea,
    )
    return coroutineScope {
        val answering = launch {
            model.state.collect { state ->
                if (state !is ProvisioningModel.Authorizing) return@collect
                val challenge = state.authorizationChallenges.first()
                if (challenge is AuthorizationChallenge.SecretText && !challenge.retry && txCode != null) {
                    model.provideAuthorizationResponse(AuthorizationResponse.SecretText(challenge.id, txCode))
                } else {
                    model.cancel()
                }
            }
        }
        try {
            model.launchOpenID4VCIProvisioning(offer, PREFERENCES, NoBackend).await()
            buildJsonObject { put("ok", true) }
        } finally {
            answering.cancel()
        }
    }
}

private fun sourceOf(wallet: Wallet) = SimplePresentmentSource(
    documentStore = wallet.store,
    documentTypeRepository = DocumentTypeRepository(),
    zkSystemRepository = ZkSystemRepository().add(LongfellowZkSystem().apply { addDefaultCircuits() }),
    showConsentPromptFn = ::promptModelSilentConsent,
    domainsMdocSignature = listOf("mdoc_no_user_auth"),
)

private suspend fun present(link: String, wallet: Wallet, engine: Engine): JsonObject {
    val redirect = withContext(JvmPromptModel.Builder().build()) {
        uriSchemePresentment(source = sourceOf(wallet), uri = link, appId = null, origin = null, httpClientEngineFactory = engine)
    }
    return buildJsonObject {
        put("ok", true)
        put("redirect_uri", redirect)
    }
}

/**
 * `collect` or `present`, with a link and a wallet file, then `--ca`, `--tx-code` and `--connect HOST=PORT`. Or `answer`, with what a page gives to the browser
 * and a wallet file, then `--protocol` and `--origin`. Returns one JSON object.
 */
private suspend fun run(args: Array<String>): JsonObject {
    val options = args.drop(3).chunked(2).groupBy({ it[0] }, { it[1] })
    val connect = options["--connect"].orEmpty().associate { it.substringBefore('=') to it.substringAfter('=').toInt() }
    return Engine(Net(connect, options["--ca"]?.single()?.let(::File))).use { engine ->
        withWallet(File(args[2])) { wallet ->
            when (args[0]) {
                "collect" -> collect(args[1], options["--tx-code"]?.single(), wallet, engine)
                "answer" -> answerPage(args[1], options.getValue("--protocol").single(), options.getValue("--origin").single(), sourceOf(wallet))
                else -> present(args[1], wallet, engine)
            }
        }
    }
}

fun main(args: Array<String>) {
    if (args.size < 3 || args[0] !in listOf("collect", "present", "answer")) {
        System.err.println("usage: collect <offer> <wallet file> ... | present <request> <wallet file> ... | answer <requests> <wallet file> ...")
        exitProcess(2)
    }
    val results = System.out
    System.setOut(System.err) // Multipaz logs there, and standard output is only for the reply.
    Logger.logPrinter = Logger.LogPrinter { _, _, _, _ -> }
    results.println(runBlocking { run(args) })
    exitProcess(0)
}
