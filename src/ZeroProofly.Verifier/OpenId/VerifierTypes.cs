using ZeroProofly.Core;

namespace ZeroProofly.Verifier.OpenId;

public sealed record OpenIdVerifierOptions
{
    /// <summary>The verifier's host. Must match the certificate and <see cref="ResponseUriBase"/>.</summary>
    public required string Host { get; init; }
    /// <summary>The answer ID is added as the last path segment.</summary>
    public required string ResponseUriBase { get; init; }
    /// <summary>The request ID is added as the last path segment.</summary>
    public required string RequestUriBase { get; init; }
    /// <summary>Where the browser returns after a same-device proof.</summary>
    public required string ReturnUri { get; init; }
    /// <summary>
    /// Checks the proofs. The verifier sees the issuer's certificate, the fact and the time, and nothing else about the credential. An issuer that gives people
    /// different certificates could still mark them, so only certificates that the issuer's published schedule has in use are accepted. A policy has at most
    /// 2 facts in each option. Answers can be 1.5 MB, so check your proxy's limit.
    /// </summary>
    public required IZeroKnowledgeProofs Proofs { get; init; }
    /// <summary>30 seconds to 15 minutes.</summary>
    public TimeSpan RequestLifetime { get; init; } = TimeSpan.FromMinutes(2);
    public bool EncryptAnswers { get; init; } = true;
    /// <summary>
    /// The verifier's address as browsers write it, such as <c>https://shop.example</c>. Needed only for the browser's Digital Credentials API. It is what stops
    /// another site from using our visitors' proofs, so never take it from a request.
    /// </summary>
    public string? Origin { get; init; }
}

/// <summary>A fact that was proved, and who stated it.</summary>
public sealed record ProvedFact(MdocClaim Claim, string IssuerId);

public enum ProofFlow
{
    /// <summary>The visitor opens a link on the device they are using.</summary>
    SameDevice,
    /// <summary>The visitor scans a code with a phone. Someone could show that code to another person.</summary>
    OtherDevice,
}

/// <summary>Why a proof was refused. <c>Declined</c> does not show that the user said no, because anyone who sees the QR code can send it.</summary>
public enum ProofFailure
{
    None, NotAnswered, Declined, Malformed, ProfileViolation, WrongClaim, TrustUnavailable, UntrustedIssuer, NotValidNow,
    /// <summary>The proof does not hold. It does not say which part is wrong.</summary>
    InvalidProof,
    /// <summary>
    /// Your <see cref="IZeroKnowledgeProofs"/> failed, so nothing is known about the proof. For a credential shown without a proof, the store could not
    /// remember that it was used.
    /// </summary>
    CheckUnavailable,
    /// <summary>A credential shown without a proof was shown before. The EU's profile makes each of them single-use.</summary>
    AlreadyUsed,
    /// <summary>
    /// Over OpenID4VP, the wallet sent more than one credential for one fact. The EU's age app does, when a person has two that fit and leaves both ticked. Only
    /// they can put it right, so ask them to try again and leave one ticked.
    /// </summary>
    SeveralCredentials,
}

/// <param name="Failure">Log it, but show users one general message, except for <see cref="ProofFailure.SeveralCredentials"/>.</param>
/// <param name="RelayProtected">False for a proof made on another device.</param>
public sealed record ProofResult(ProofFailure Failure, IReadOnlyList<ProvedFact> Facts, bool RelayProtected)
{
    public bool IsValid => Failure == ProofFailure.None;
}

/// <param name="Link">Show it as a button on the same device, or as a QR code for another one.</param>
public sealed record ProofRequest(string Link);

/// <param name="Json">Holds no secret of the verifier. A script on your page gives it to the browser: <c>navigator.credentials.get({ digital: JSON.parse(json) })</c>.</param>
public sealed record BrowserProofRequest(string Json);
