using System.Text;
using System.Text.Json;
using ZeroProofly.Core;
using ZeroProofly.Core.Jose;

namespace ZeroProofly.Testing;

/// <summary>A request in the EU's profile of OpenID4VP, from an <c>av://</c> link, read as a strict wallet would. It is not signed, so anyone could have made it.</summary>
/// <param name="ClientId"><c>redirect_uri:</c> and the response URI.</param>
/// <param name="State">Optional in the EU's profile.</param>
internal sealed record EuAgeRequest(AskedFact Fact, string Host, string ClientId, string ResponseUri, string Nonce, string? State)
{
    public const string Scheme = "av";
    private const string Where = "The request";

    /// <summary>OpenID4VP 1.0's transcript for a client without a key, as the EU's profile has it.</summary>
    public byte[] SessionTranscript() => Core.Mdoc.SessionTranscript.ForRedirect(ClientId, Nonce, null, ResponseUri);

    public static EuAgeRequest Read(string link)
    {
        var query = VerifierRequest.ReadLink(link, Scheme);
        Json.Require(query["request"] is null && query["request_uri"] is null, "The EU's profile sends the whole request in the link, with no request or request_uri.");
        Json.Require(query["response_type"] == "vp_token", "response_type must be vp_token.");
        Json.Require(query["response_mode"] == "direct_post", "response_mode must be direct_post. The EU's profile has no encryption.");
        var responseUri = query["response_uri"];
        Json.Require(WalletHttp.IsHttps(responseUri, out var uri), "response_uri must be HTTPS.");
        Json.Require(query["client_id"] == "redirect_uri:" + responseUri, "client_id must be redirect_uri: and the response_uri.");
        var nonce = query["nonce"];
        Json.Require(!string.IsNullOrEmpty(nonce), $"{Where} has no nonce.");
        Json.Require(query["state"] is not "", "state is empty.");
        JsonElement dcql;
        try
        {
            dcql = StrictJson.ParseObject(Encoding.UTF8.GetBytes(query["dcql_query"] ?? throw Json.Refuse($"{Where} has no dcql_query.")), 64 * 1024);
        }
        catch (MalformedJoseException e)
        {
            throw Json.Refuse($"{Where} is not allowed. {e.Message}");
        }
        Json.Require(!dcql.Has("credential_sets"), "Only one credential is supported.");
        var credentials = dcql.Required("credentials", JsonValueKind.Array, Where);
        Json.Require(credentials.GetArrayLength() == 1, "The EU's profile asks for one credential.");
        var entry = credentials[0];
        Json.Require(StrictJson.Text(entry, "format") == "mso_mdoc", "The format must be mso_mdoc.");
        var type = entry.Required("meta", JsonValueKind.Object, "An entry").RequiredText("doctype_value", "An entry");
        var claims = entry.Required("claims", JsonValueKind.Array, "An entry");
        Json.Require(claims.GetArrayLength() == 1, "The entry must ask for exactly one claim. This wallet shows nothing else.");
        Json.Require(!claims[0].Has("values"), "Asking for certain values is not supported.");
        var path = claims[0].Required("path", JsonValueKind.Array, "An entry").Texts("A claim's path");
        Json.Require(path.Length == 2, "A claim's path must have a namespace and a name.");
        return new(new AskedFact(entry.RequiredText("id", "An entry"), new MdocClaim(type, path[0], path[1])), uri.Host, query["client_id"]!, responseUri!, nonce!, query["state"]);
    }
}
