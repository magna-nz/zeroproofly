using System.Security.Cryptography;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Jose;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Tests.Support;

namespace ZeroProofly.Core.Tests;

public class IsoEncryptionTests
{
    private const int Max = 100_000;
    private const string Origin = "https://shop.example";
    private static readonly byte[] Nonce = RandomNumberGenerator.GetBytes(32);
    private static readonly byte[] PrivateKey = P256.GeneratePrivateKey();
    private static readonly byte[] PublicKey = P256.GetPublicKey(PrivateKey);
    private static readonly string Info = IsoEncryption.CreateInfo(Nonce, PublicKey);
    private static readonly byte[] Transcript = SessionTranscript.ForIsoBrowserApi(Origin, Info);
    private static readonly byte[] Plaintext = [1, 2, 3];

    private static byte[] Decrypt(string answer, int max = Max) => IsoEncryption.Decrypt(PrivateKey, Transcript, answer, max);

    private static string Answer(string name = "dcapi", Action<Fields>? change = null)
    {
        var (encapsulated, ciphertext) = Hpke.Seal(PublicKey, Transcript, Plaintext);
        var fields = new Fields().Set("enc", Cbor.Bytes(encapsulated)).Set("cipherText", Cbor.Bytes(ciphertext));
        change?.Invoke(fields);
        return Base64Url.Encode(Cbor.List(Cbor.Text(name), fields.Encode()));
    }

    /// <summary>Written out by hand, from what Multipaz and the EU's app read.</summary>
    [Fact]
    public void The_request_and_transcript_have_exactly_this_form()
    {
        var key = new Fields().Set(1, Cbor.Int(2)).Set(-1, Cbor.Int(1)).Set(-2, Cbor.Bytes(PublicKey[..32])).Set(-3, Cbor.Bytes(PublicKey[32..]));
        var info = Base64Url.Encode(Cbor.List(Cbor.Text("dcapi"), new Fields().Set("nonce", Cbor.Bytes(Nonce)).Set("recipientPublicKey", key.Encode()).Encode()));
        Assert.Equal(info, Info);
        var hash = SHA256.HashData(Cbor.List(Cbor.Text(info), Cbor.Text(Origin)));
        Assert.Equal(Cbor.List(Cbor.Null, Cbor.Null, Cbor.List(Cbor.Text("dcapi"), Cbor.Bytes(hash))), Transcript);
    }

    [Fact]
    public void The_transcript_depends_on_the_origin_and_the_request()
    {
        byte[][] all =
        [
            Transcript, SessionTranscript.ForIsoBrowserApi("https://evil.example", Info), SessionTranscript.ForIsoBrowserApi(Origin, IsoEncryption.CreateInfo(new byte[32], PublicKey)),
            SessionTranscript.ForIsoBrowserApi(Origin, IsoEncryption.CreateInfo(Nonce, P256.GetPublicKey(P256.GeneratePrivateKey()))), SessionTranscript.ForBrowserApi(Origin, Info, null),
        ];
        Assert.Equal(all.Length, all.Select(Convert.ToHexString).Distinct().Count());
    }

    [Fact]
    public void Decrypts_what_a_wallet_encrypts()
    {
        Assert.Equal(Plaintext, Decrypt(IsoEncryption.Encrypt(Info, Transcript, Plaintext)));
        Assert.Equal(Plaintext, Decrypt(Answer())); // The control for the refusals below.
        IsoEncryption.CheckWorks();
    }

    [Fact]
    public void Refuses_every_other_answer_with_one_message()
    {
        var good = Answer();
        var bytes = Base64Url.Decode(good);
        var otherOrigin = SessionTranscript.ForIsoBrowserApi("https://evil.example", Info);
        string[] all =
        [
            "", "!", good + "A", Base64Url.Encode([.. bytes, 0]), Base64Url.Encode(bytes[..^1]), Answer("other"), Answer(change: f => f.Remove("enc")), Answer(change: f => f.Remove("cipherText")),
            Answer(change: f => f.Set("id", Cbor.Int(1))), Answer(change: f => f.Set("enc", Cbor.Bytes(new byte[65]))), Answer(change: f => f.Set("enc", Cbor.Text("x"))),
            Answer(change: f => f.Set("cipherText", Cbor.Bytes([]))), Base64Url.Encode(Cbor.List(Cbor.Text("dcapi"))), Base64Url.Encode(Cbor.Map()),
            Base64Url.Encode([0x83, .. bytes[1..], 0xf6]), IsoEncryption.Encrypt(Info, otherOrigin, Plaintext),
            IsoEncryption.Encrypt(IsoEncryption.CreateInfo(Nonce, P256.GetPublicKey(P256.GeneratePrivateKey())), Transcript, Plaintext),
        ];
        foreach (var bad in all) AssertRefused(() => Decrypt(bad));
        AssertRefused(() => Decrypt(good, good.Length - 1));
        Assert.Equal(Plaintext, Decrypt(good, good.Length));

        static void AssertRefused(Action decrypt)
        {
            var error = Assert.Throws<MalformedMdocException>(decrypt);
            Assert.Equal("The answer could not be decrypted.", error.Message);
            Assert.Null(error.InnerException);
        }
    }

    [Fact]
    public void A_wallet_refuses_a_false_key()
    {
        byte[] offCurve = [.. PublicKey[..^1], (byte)(PublicKey[^1] ^ 1)];
        Assert.Throws<MalformedMdocException>(() => IsoEncryption.Encrypt(IsoEncryption.CreateInfo(Nonce, offCurve), Transcript, Plaintext));
        Assert.Throws<MalformedMdocException>(() => IsoEncryption.Encrypt("", Transcript, Plaintext));
    }
}
