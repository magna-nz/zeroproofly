using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Tests.Support;
using ZeroProofly.Verifier.OpenId;
using static ZeroProofly.Core.Tests.Support.Cbor;

namespace ZeroProofly.Testing.Tests;

/// <summary>It must refuse whatever a real check would. Otherwise a site's own tests would pass with something wrong.</summary>
public class PretendProofsTests
{
    private const string Time = "2026-12-22T10:30:00Z";
    private static readonly byte[] Transcript = ResponseBuilder.Transcript;
    private static readonly PretendProofs Proofs = new();
    private static readonly ZeroKnowledgeProof Good = Make(_ => { });

    /// <summary>A pretend proof from parts written by hand.</summary>
    private static ZeroKnowledgeProof Make(Action<ResponseBuilder> change)
    {
        var builder = new ResponseBuilder { Session = PretendProofs.Bind(Transcript, Time, MdocClaim.AgeOver18.DocType) };
        change(builder);
        return new(PretendProofs.SystemId, MdocClaim.AgeOver18, Time, TestKeys.Issuer.PublicKey, Transcript, builder.Build());
    }

    [Fact]
    public async Task Accepts_a_good_one() => Assert.True(await Proofs.VerifyAsync(Good));

    /// <summary>Everything that a site gives to the check.</summary>
    [Fact]
    public async Task Covers_everything_that_a_real_proof_covers()
    {
        foreach (var bad in new[]
        {
            Good with { SystemId = Good.SystemId.Replace("_0_1_", "_1_1_") },
            Good with { Claim = Good.Claim with { Element = "age_over_21" } },
            Good with { Claim = Good.Claim with { DocType = "example.club.1" } }, // Only the holder can say another.
            Good with { Timestamp = "2026-12-22T10:30:01Z" },
            Good with { Timestamp = "2027-01-12T10:30:00Z" }, // After the credential's end.
            Good with { Timestamp = "yesterday" },
            Good with { IssuerKey = TestKeys.Site.PublicKey },
            Good with { IssuerKey = [] },
            Good with { SessionTranscript = SessionTranscript.ForRedirect("x509_san_dns:shop.example", "other", null, "https://shop.example/response") },
            Good with { Proof = [] },
            Good with { Proof = Good.Proof[..^1] },
            Good with { Proof = [.. Good.Proof, 0] },
        }) Assert.False(await Proofs.VerifyAsync(bad));
        await Assert.ThrowsAsync<ArgumentNullException>(() => Proofs.VerifyAsync(null!));
    }

    /// <summary>A real proof does not either. So a site that does not keep each issuer to one type fails its tests too.</summary>
    [Fact]
    public async Task Does_not_notice_another_namespace_or_a_holder_who_lies_about_the_document_type()
    {
        Assert.True(await Proofs.VerifyAsync(Good with { Claim = Good.Claim with { Namespace = "example.club.2" } }));
        var lie = Make(b => b.Session = PretendProofs.Bind(Transcript, Time, "example.club.1"));
        Assert.True(await Proofs.VerifyAsync(lie with { Claim = new("example.club.1", "example.club.1", "age_over_18") }));
    }

    public static TheoryData<string> Changes =>
        ["value", "tracking field", "outer field", "field order", "dates", "ended", "issuer key", "issuer signature", "digest", "session", "device doctype", "device key", "certificate"];

    [Theory, MemberData(nameof(Changes))]
    public async Task Refuses_a_credential_with_one_thing_wrong(string change) => Assert.False(await Proofs.VerifyAsync(Make(builder =>
    {
        var credential = builder.Credential;
        switch (change)
        {
            case "value": credential.Item.Set("elementValue", False); break;
            case "tracking field": credential.Mso.Set("status", Int(1)); break;
            case "field order": credential.Item.Reverse(); break;
            case "outer field": builder.Top.Set("tag", Int(1)); break;
            case "dates": credential.Validity.Set("validUntil", Date("2027-01-11T00:00:01Z")); break;
            case "ended":
                foreach (var (name, date) in new[] { ("signed", "2026-11-30"), ("validFrom", "2026-11-30"), ("validUntil", "2026-12-21") }) credential.Validity.Set(name, Date($"{date}T00:00:00Z"));
                break;
            case "issuer key": credential.Seed = TestKeys.Seed(77); break;
            case "issuer signature": credential.Signature = new byte[64]; break;
            case "digest": credential.ValueDigests = Map((Text(CredentialBuilder.Type), Map((Int(0), Bytes(new byte[32]))))); break;
            case "session": builder.Session = Transcript; break; // Without the time and type.
            case "device doctype": builder.SignedDocType = "eu.europa.ec.av.2"; break;
            case "device key": credential.SetDeviceKey(TestKeys.Site.PublicKey); break;
            case "certificate": credential.UnprotectedHeaders.Set(33, Bytes(TestKeys.Flip(TestKeys.IssuerCertificate, 100))); break;
            default: throw new ArgumentException(change);
        }
    })));

    [Fact]
    public async Task Refuses_every_changed_bit_and_every_cut()
    {
        for (var i = 0; i < Good.Proof.Length; i++)
        {
            Assert.False(await Proofs.VerifyAsync(Good with { Proof = TestKeys.Flip(Good.Proof, i, i % 8) }), $"byte {i}");
            Assert.False(await Proofs.VerifyAsync(Good with { Proof = Good.Proof[..i] }), $"length {i}");
        }
    }

    /// <summary>The name must not look like a real system's, or a real wallet could try to use it.</summary>
    [Fact]
    public void Its_name_says_that_no_circuit_has_it() => Assert.Matches("^longfellow-libzk-v1_0_1_0_0_0{64}$", Assert.Single(Proofs.SystemIds));
}
