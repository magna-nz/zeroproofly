namespace ZeroProofly.EuAge;

/// <summary>Which of the EU's age verification trusted lists to read, and who may sign it.</summary>
/// <param name="Address">Where the list is. HTTPS only.</param>
/// <param name="ListType">The list's TSLType, exactly. So that a list of another kind, or the test list in place of the live one, is refused.</param>
/// <param name="Signers">
/// DER certificates. The list must be signed by exactly one of them, and it must be valid at the time. A list never adds to these.
/// To use new ones before this package is updated, give your own: <c>EuAgeList.Live with { Signers = [...] }</c>.
/// </param>
public sealed record EuAgeList(Uri Address, string ListType, IReadOnlyList<byte[]> Signers)
{
    /// <summary>
    /// The live list, with Denmark's AltID. Signed by one of the six certificates that the Commission published in the Official Journal,
    /// C/2026/1944, on 15 April 2026. They are also the ones that the live list names for itself.
    /// </summary>
    public static EuAgeList Live { get; } = new(
        new Uri("https://trust.tech.ec.europa.eu/lists/age-verification/av-tl.xml"),
        "http://trust.tech.ec.europa.eu/lists/age-verification/tsl-type",
        Load("live-236103f03a8031ae", "live-b63d416744e7098b", "live-c0641c4f7d56c431", "live-d2064fdd70f6982d", "live-df7e29360c34b2b8", "live-e0a620fbb6747362"));

    /// <summary>
    /// The test list, with the EU's test issuers and its reference issuer. Never use it for real visitors: its issuers give credentials to anyone.
    /// It is signed by "TEST European Commission", which the list itself does not name. We took that certificate from the list on 28 December 2026.
    /// <see cref="EuAgeSetup.TrustEuAgeList"/> logs a warning if it is used outside development.
    /// </summary>
    public static EuAgeList Test { get; } = new(
        new Uri("https://acceptance.trust.tech.ec.europa.eu/lists/age-verification/av-tl.xml"),
        "https://trust.tech.ec.europa.eu/lists/age-verification/tsl-type",
        Load("test-0ccf87a5abf4db89"));

    /// <summary>Whether it is the test list, also from another address or with other signers.</summary>
    internal bool IsTest => Address == Test.Address || (Signers ?? []).Any(s => Test.Signers.Any(t => t.AsSpan().SequenceEqual(s)));

    private static IReadOnlyList<byte[]> Load(params string[] names) => Array.AsReadOnly(names.Select(name =>
    {
        using var stream = typeof(EuAgeList).Assembly.GetManifestResourceStream($"Signers/{name}.der") ?? throw new InvalidOperationException($"{name} is missing from the package.");
        using var copy = new MemoryStream();
        stream.CopyTo(copy);
        return copy.ToArray();
    }).ToArray());
}
