using System.Security.Cryptography;
using System.Text;
using ZeroProofly.Core.Crypto;
using static ZeroProofly.Core.Tests.Support.Cbor;

namespace ZeroProofly.Core.Tests;

public class HpkeTests
{
    // RFC 9180, appendix A.3.1: base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM. The first message.
    private static readonly byte[] PrivateKey = Hex("f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2");
    private static readonly byte[] PublicKey = Hex("fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0");
    private static readonly byte[] Encapsulated = Hex("04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4");
    private static readonly byte[] Info = Ascii("Ode on a Grecian Urn");
    private static readonly byte[] Aad = Ascii("Count-0");
    private static readonly byte[] Ciphertext = Hex("5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434");

    [Fact]
    public void Opens_the_published_example() =>
        Assert.Equal("Beauty is truth, truth beauty", Encoding.ASCII.GetString(Hpke.Open(PrivateKey, Encapsulated, Info, Ciphertext, Aad)));

    [Fact]
    public void Opens_what_it_seals()
    {
        Assert.Equal(PublicKey, P256.GetPublicKey(PrivateKey));
        foreach (var size in new[] { 0, 1, 16, 400_000 })
        {
            var text = RandomNumberGenerator.GetBytes(size);
            var (encapsulated, ciphertext) = Hpke.Seal(PublicKey, Info, text);
            Assert.Equal((65, 4, size + 16), (encapsulated.Length, encapsulated[0], ciphertext.Length));
            Assert.Equal(text, Hpke.Open(PrivateKey, encapsulated, Info, ciphertext));
        }
        Assert.NotEqual(Hpke.Seal(PublicKey, Info, [1]).Encapsulated, Hpke.Seal(PublicKey, Info, [1]).Encapsulated); // A new key each time.
    }

    [Fact]
    public void Refuses_when_anything_differs()
    {
        byte[] Changed(byte[] value, int at)
        {
            var copy = value.ToArray();
            copy[at] ^= 1;
            return copy;
        }
        var other = P256.GeneratePrivateKey();
        Action[] all =
        [
            () => Hpke.Open(other, Encapsulated, Info, Ciphertext, Aad), () => Hpke.Open(PrivateKey, Hpke.Seal(PublicKey, Info, []).Encapsulated, Info, Ciphertext, Aad),
            () => Hpke.Open(PrivateKey, Encapsulated, Changed(Info, 0), Ciphertext, Aad), () => Hpke.Open(PrivateKey, Encapsulated, Info, Ciphertext),
            () => Hpke.Open(PrivateKey, Encapsulated, Info, Changed(Ciphertext, 0), Aad), () => Hpke.Open(PrivateKey, Encapsulated, Info, Changed(Ciphertext, Ciphertext.Length - 1), Aad),
            () => Hpke.Open(PrivateKey, Encapsulated, Info, Ciphertext[..^1], Aad), () => Hpke.Open(PrivateKey, Encapsulated, Info, Ciphertext[..15], Aad), () => Hpke.Open(PrivateKey, Encapsulated, Info, [], Aad),
        ];
        foreach (var open in all) Assert.ThrowsAny<CryptographicException>(open);
    }

    /// <summary>A point that is not on the curve could give away the private key.</summary>
    [Fact]
    public void Refuses_a_false_sender_key()
    {
        byte[] offCurve = [.. Encapsulated[..^1], (byte)(Encapsulated[^1] ^ 1)];
        byte[] compressed = [2, .. Encapsulated[1..33]];
        foreach (var bad in new[] { offCurve, compressed, [], Encapsulated[1..], [.. Encapsulated, 0], [6, .. Encapsulated[1..]], [4, .. new byte[64]] })
            Assert.ThrowsAny<CryptographicException>(() => Hpke.Open(PrivateKey, bad, Info, Ciphertext, Aad));
        Assert.ThrowsAny<ArgumentException>(() => Hpke.Seal(offCurve[1..], Info, []));
    }
}
