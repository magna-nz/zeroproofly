using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ZeroProofly.Core.Jose;

namespace ZeroProofly.Verifier.OpenId;

/// <summary>How to read and check an answer over one protocol.</summary>
/// <param name="KeyId">Null for a protocol whose keys have none.</param>
/// <param name="PrivateKey">Null if answers are not encrypted.</param>
/// <param name="Transcript">Made with the request, from the origin in the verifier's settings.</param>
/// <param name="AllowsPlain">The request said that a credential without a proof would do, which only the EU's issuers may send.</param>
internal sealed record SavedProtocol(string? KeyId, byte[]? PrivateKey, byte[] Transcript, bool AllowsPlain = false);

/// <summary>What the verifier remembers about a request that it made through the browser. An answer is checked against this, and never against what the answer says.</summary>
/// <param name="Protocols">Those that were offered, by name.</param>
internal sealed record SavedBrowserRequest(string Id, ProofPolicy Policy, IReadOnlyDictionary<string, SavedProtocol> Protocols)
{
    public byte[] ToBytes()
    {
        var protocols = new JsonObject();
        foreach (var (name, saved) in Protocols)
        {
            var json = new JsonObject { ["transcript"] = Base64Url.Encode(saved.Transcript) };
            if (saved.KeyId is not null) json["kid"] = saved.KeyId;
            if (saved.PrivateKey is not null) json["key"] = Base64Url.Encode(saved.PrivateKey);
            if (saved.AllowsPlain) json["plain"] = true;
            protocols[name] = json;
        }
        return Encoding.UTF8.GetBytes(new JsonObject { ["id"] = Id, ["policy"] = Policy.ToJson(), ["protocols"] = protocols }.ToJsonString());
    }

    public static SavedBrowserRequest Read(byte[] bytes)
    {
        var json = StrictJson.ParseObject(bytes, bytes.Length);
        return new(json.GetProperty("id").GetString()!, ProofPolicy.FromJson(json.GetProperty("policy")),
            json.GetProperty("protocols").EnumerateObject().ToDictionary(p => p.Name, p => new SavedProtocol(StrictJson.Text(p.Value, "kid"),
                StrictJson.Text(p.Value, "key") is { } key ? Base64Url.Decode(key) : null, Base64Url.Decode(p.Value.GetProperty("transcript").GetString()!),
                p.Value.TryGetProperty("plain", out var plain) && plain.GetBoolean()), StringComparer.Ordinal));
    }
}
