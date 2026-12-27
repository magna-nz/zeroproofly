package zeroproofly.wallet

import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import java.io.File
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.crypto.Algorithm
import org.multipaz.document.Document
import org.multipaz.document.DocumentStore
import org.multipaz.document.buildDocumentStore
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.longfellow.LongfellowZkSystem
import org.multipaz.presentment.PresentmentCredentialMatchSourceOpenID4VP
import org.multipaz.presentment.PresentmentData
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.presentment.uriSchemePresentment
import org.multipaz.prompt.AndroidPromptModel
import org.multipaz.provisioning.AuthorizationChallenge
import org.multipaz.provisioning.AuthorizationResponse
import org.multipaz.provisioning.CredentialKeyAttestation
import org.multipaz.provisioning.DocumentProvisioningHandler
import org.multipaz.provisioning.DocumentProvisioningSettings
import org.multipaz.provisioning.ProvisioningModel
import org.multipaz.provisioning.openid4vci.OpenID4VCIBackend
import org.multipaz.provisioning.openid4vci.OpenID4VCIClientPreferences
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.request.OpenID4VPRequesterIdentity
import org.multipaz.request.Requester
import org.multipaz.securearea.AndroidKeystoreSecureArea
import org.multipaz.securearea.KeyAttestation
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.storage.android.AndroidStorage

private val PREFERENCES = OpenID4VCIClientPreferences(
    clientId = "zeroproofly-test-wallet",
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

/** A fact as its owner sees it. */
data class Held(val fact: String, val issuer: String)

/** What an offer link says, before anything is fetched. */
class Offer(val link: String) {
    private val content = Json.parseToJsonElement(requireNotNull(Uri.parse(link).getQueryParameter("credential_offer")) { "The offer is not in the link" }).jsonObject
    val issuer: String = requireNotNull(Uri.parse(content.getValue("credential_issuer").jsonPrimitive.content).host) { "The offer names no issuer" }
    val needsCode = content["grants"]?.jsonObject?.values?.any { "tx_code" in it.jsonObject } == true
}

/** Credentials in the app's private storage, with their keys in Android Keystore. */
class Wallet private constructor(private val store: DocumentStore, private val keys: AndroidKeystoreSecureArea) {
    companion object {
        suspend fun open(context: Context): Wallet {
            val storage = AndroidStorage(File(context.noBackupFilesDir, "wallet.db").path)
            val keys = AndroidKeystoreSecureArea.create(storage)
            return Wallet(buildDocumentStore(storage, SecureAreaRepository.Builder().add(keys).build()) {}, keys)
        }
    }

    private val prompts = AndroidPromptModel.Builder().build()

    /** Made once, because reading the circuits takes a while. */
    private val proofs by lazy {
        val began = SystemClock.elapsedRealtime()
        val system = LongfellowZkSystem().apply { addDefaultCircuits() }
        TestLog.write("circuits") { put("ms", SystemClock.elapsedRealtime() - began) }
        ZkSystemRepository().add(MeasuredProofs(system))
    }

    suspend fun held(): List<Held> = store.listDocuments().filter { it.getCertifiedCredentials().isNotEmpty() }.map(::describe)

    private fun describe(document: Document) = Held(document.displayName ?: "?", document.appData?.decodeToString() ?: "?")

    /** @param askCode Asks the owner for the transaction code. The value is true if the last one was wrong. Null gives up. */
    suspend fun collect(offer: Offer, askCode: suspend (Boolean) -> String?): Held {
        val model = ProvisioningModel(
            documentProvisioningHandler = DocumentProvisioningHandler(keys, store, defaultDocumentProvisioningSettings = DocumentProvisioningSettings(requestUserAuth = false)),
            httpClient = Net.client(),
            promptModel = prompts,
            authorizationSecureArea = keys,
        )
        return coroutineScope {
            val answering = launch {
                model.state.collect { state ->
                    if (state !is ProvisioningModel.Authorizing) return@collect
                    val challenge = state.authorizationChallenges.first()
                    val code = if (challenge is AuthorizationChallenge.SecretText) askCode(challenge.retry) else null
                    if (code == null) model.cancel() else model.provideAuthorizationResponse(AuthorizationResponse.SecretText(challenge.id, code))
                }
            }
            try {
                val document = model.launchOpenID4VCIProvisioning(offer.link, PREFERENCES, NoBackend, appData = offer.issuer.encodeToByteString()).await()
                record(document)
                describe(document)
            } finally {
                answering.cancel()
                model.cancel()
            }
        }
    }

    /**
     * @param ask Shows who asks for which facts. Returns whether the owner agrees.
     * @param refused Gets the address to go back to if the owner does not.
     * @return The address to go back to.
     */
    suspend fun present(link: String, ask: suspend (site: String, facts: List<Held>) -> Boolean, refused: (String) -> Unit): String? {
        val source = SimplePresentmentSource(
            documentStore = store,
            documentTypeRepository = DocumentTypeRepository(),
            zkSystemRepository = proofs,
            showConsentPromptFn = { requester, _, data, _, _ ->
                val selection = data.select(emptyList())
                check(selection.matches.isNotEmpty()) { "Nothing here fits what the site asks" } // It said that it can do without.
                // Multipaz would also send the credential itself, which tells who the owner is.
                check(selection.matches.all { (it.source as PresentmentCredentialMatchSourceOpenID4VP).credentialQuery.format == "mso_mdoc_zk" }) { "The site does not ask for a zero-knowledge proof" }
                // The issuer chose the name, so also show the element that the site really gets.
                val facts = selection.matches.map { match ->
                    val elements = match.claims.keys.joinToString { (it as MdocRequestedClaim).dataElementName }
                    describe(match.credential.document).let { it.copy(fact = "${it.fact} ($elements)") }
                }
                if (ask(host(requester), facts)) selection else null
            },
            domainsMdocSignature = listOf("mdoc_no_user_auth"),
        )
        return withContext(prompts) {
            uriSchemePresentment(source = source, uri = link, appId = null, origin = null, httpClientEngineFactory = Net, onErrorRedirectUri = refused)
        }
    }

    /** Multipaz has checked that the request and the address for the answer belong to this name. */
    private fun host(requester: Requester): String {
        val id = (requester.requesterIdentities.single() as OpenID4VPRequesterIdentity).clientId
        check(id.startsWith("x509_san_dns:")) { "The request does not name its site" }
        return id.removePrefix("x509_san_dns:")
    }

    /** What the test looks for in the answers. */
    private suspend fun record(document: Document) {
        for (credential in document.getCertifiedCredentials().filterIsInstance<KeyBoundMdocCredential>()) {
            val key = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey(credential.alias, null) as PrivateKey
            val info = KeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java)
            val algorithm = keys.getKeyInfo(credential.alias).algorithm.name
            TestLog.write("collected") {
                put("docType", credential.docType)
                put("algorithm", algorithm)
                put("keyCanLeave", key.encoded != null)
                put("keyIn", if (Build.VERSION.SDK_INT < 31) "unknown" else when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> "a separate secure chip"
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "the secure part of the processor"
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
                    else -> "unknown"
                })
                put("issuerSigned", Base64.encodeToString(credential.issuerProvidedData.toByteArray(), Base64.NO_WRAP))
            }
        }
    }
}
