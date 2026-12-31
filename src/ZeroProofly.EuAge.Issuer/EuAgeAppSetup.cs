using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ZeroProofly.Core;
using ZeroProofly.Core.Rules;
using ZeroProofly.Issuer.AspNetCore;
using ZeroProofly.Issuer.OpenId;

namespace ZeroProofly.EuAge.Issuer;

/// <summary>For <see cref="EuAgeAppIssuing.ForEuAgeApp"/>. Every default is the EU's.</summary>
public sealed class EuAgeAppSetup
{
    internal EuAgeAppSetup() { }

    /// <summary>The most credentials in a batch, 1 to 100. The EU recommends 30 (section 3.4.1), and its app asks for 30.</summary>
    public int BatchSize { get; set; } = 30;

    /// <summary>1 to 3 months, from 00:00:00 UTC of the day of issuing. The EU recommends at most 3 (section 3.4.3).</summary>
    public int LifetimeMonths { get; set; } = 3;

    /// <summary>To sign with a key service instead of <c>ZeroProofly:Issuer:Authority:Key</c>. Its key must be the certificate's.</summary>
    public Func<IServiceProvider, ISigningKey>? Key { get; set; }

    /// <summary>
    /// The signing certificates, in DER, of the wallet providers whose attestations are taken, beside those of the setting
    /// <c>ZeroProofly:Issuer:EuAge:TrustedAttesters</c>. Only each one's key is used.
    /// </summary>
    public IList<byte[]> TrustedAttesters { get; } = [];

    /// <summary>
    /// The most time that a wallet attestation may still have before it ends, 5 minutes to 366 days. The EU's own limit is 24 hours (technical specification
    /// TS3, section 2.2.1.1), and its app sends one of 5 minutes. Another 5 minutes are allowed for a clock that is ahead. Raise it only for a wallet provider whose attestations last for longer.
    /// </summary>
    public TimeSpan MaxAttestationLifetime { get; set; } = TimeSpan.FromHours(24);

    /// <summary>
    /// Turn off only to test with other wallets. The EU's app then collects nothing, because it always sends a wallet attestation and needs the issuer to ask
    /// for one. A warning is logged outside Development.
    /// </summary>
    public bool RequireWalletAttestation { get; set; } = true;
}

public static class EuAgeAppIssuing
{
    public const string TrustedAttestersSetting = "ZeroProofly:Issuer:EuAge:TrustedAttesters";

    /// <summary>
    /// Gives the EU's age credentials to the EU's age verification app (SPEC.md section 6). It signs with a document signing certificate from your
    /// authority, as <see cref="IssuerSetup.UseAuthorityCertificate"/> does, from the settings <c>ZeroProofly:Issuer:Authority:Key</c>,
    /// <c>:Certificate</c> and <c>:CaCertificate</c>. Every credential holds <c>age_over_18</c> and the issuer's other ages, true or false, and only a
    /// user who is over 18 gets them. A batch has 30. The token endpoint requires a wallet attestation from a provider in
    /// <c>ZeroProofly:Issuer:EuAge:TrustedAttesters</c>, one or more DER certificates in base64, separated by spaces.
    /// </summary>
    /// <remarks>
    /// With no facts, it offers <c>age_over_18</c> alone. Offers name <see cref="EuAgeIssuerOptions.ConfigurationId"/>. The EU also needs your authority on its
    /// trusted list, which a member state's registrar adds: that is not code.
    /// </remarks>
    /// <exception cref="InvalidOperationException">It, or <see cref="IssuerSetup.UseAuthorityCertificate"/>, was already called.</exception>
    public static void ForEuAgeApp(this IssuerSetup issuer, Action<EuAgeAppSetup>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        if (issuer.WalletAttestation is not null) throw new InvalidOperationException("ForEuAgeApp was already called. Call it once.");
        var eu = new EuAgeAppSetup();
        configure?.Invoke(eu);
        issuer.UseAuthorityCertificate(authority =>
        {
            authority.BatchSize = eu.BatchSize;
            authority.LifetimeMonths = eu.LifetimeMonths;
            authority.Key = eu.Key;
        });
        issuer.DefaultFacts = [Fact.AgeAtLeast(18)];
        byte[][] own = [.. eu.TrustedAttesters];
        var (require, maxLifetime) = (eu.RequireWalletAttestation, eu.MaxAttestationLifetime);
        issuer.WalletAttestation = provider => Attestation(provider, own, require, maxLifetime);
    }

    /// <summary>Read when the app starts, so that a wrong certificate stops it.</summary>
    private static ClientAttestationOptions? Attestation(IServiceProvider provider, byte[][] own, bool require, TimeSpan maxLifetime)
    {
        var configured = provider.GetRequiredService<IConfiguration>()[TrustedAttestersSetting] is { } text && !string.IsNullOrWhiteSpace(text)
            ? text.Split(' ', StringSplitOptions.RemoveEmptyEntries) : [];
        if (!require)
        {
            if (configured.Length > 0 || own.Length > 0) throw new InvalidOperationException($"{TrustedAttestersSetting} is set, but RequireWalletAttestation is false.");
            if (!provider.GetRequiredService<IHostEnvironment>().IsDevelopment())
                provider.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(EuAgeAppIssuing))
                    .LogWarning("Wallet attestation is off. The EU's age verification app cannot collect credentials, and any wallet can. Turn it off only for tests.");
            return null;
        }

        var keys = new List<byte[]>();
        foreach (var value in configured)
        {
            try
            {
                keys.Add(ClientAttestationOptions.KeyOf(Convert.FromBase64String(value)));
            }
            catch (Exception e) when (e is FormatException or ArgumentException)
            {
                throw new InvalidOperationException($"{TrustedAttestersSetting} cannot be used. Each value is a DER certificate with a P-256 key, in base64. {e.Message}", e);
            }
        }
        foreach (var certificate in own)
        {
            try
            {
                keys.Add(ClientAttestationOptions.KeyOf(certificate ?? throw new ArgumentException("A certificate in TrustedAttesters is null.")));
            }
            catch (ArgumentException e)
            {
                throw new InvalidOperationException($"TrustedAttesters cannot be used. {e.Message}", e);
            }
        }
        if (keys.Count == 0)
            throw new InvalidOperationException($"{TrustedAttestersSetting} is not set. It is the signing certificate of each wallet provider whose apps may collect credentials, in base64 DER, separated by spaces. The EU's app sends its attestation with each token request.");
        return new ClientAttestationOptions { TrustedKeys = keys, MaxLifetime = maxLifetime };
    }
}
