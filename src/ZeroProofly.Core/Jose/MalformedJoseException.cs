namespace ZeroProofly.Core.Jose;

/// <summary>Bad base64url, JSON, JWT or JWK.</summary>
internal sealed class MalformedJoseException(string message) : Exception(message);
