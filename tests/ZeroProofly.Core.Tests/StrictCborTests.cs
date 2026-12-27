using System.Text.Json;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Mdoc;
using ZeroProofly.Core.Tests.Support;
using ZeroProofly.Testing;
using static ZeroProofly.Core.Tests.Support.Cbor;

namespace ZeroProofly.Core.Tests;

/// <summary>The parse rules of SPEC.md section 3, tried in every map of a credential and of a response.</summary>
public class StrictCborTests
{
    private static readonly byte[] Credential = new CredentialBuilder().Build();
    private static readonly byte[] Response = new ResponseBuilder().Build();

    private static void Parse(byte[] data, bool isResponse)
    {
        if (isResponse) DeviceResponse.Parse(data);
        else IssuerSigned.Parse(data);
    }

    /// <summary>Runs a change on every value in both messages, on a fresh copy each time.</summary>
    private static int OnEveryNode(Func<CborNode, bool> filter, Action<CborNode, Func<byte[]>, bool> test)
    {
        var count = 0;
        foreach (var (data, isResponse) in new[] { (Credential, false), (Response, true) })
        {
            var total = CborNode.Decode(data).All().Count();
            for (var i = 0; i < total; i++)
            {
                var root = CborNode.Decode(data);
                var node = root.All().ElementAt(i);
                if (!filter(node)) continue;
                test(node, root.Encode, isResponse);
                count++;
            }
        }
        return count;
    }

    /// <summary>Maps whose keys are names or numbers chosen by the issuer, not fixed fields.</summary>
    private static bool IsOpenMap(CborNode node) =>
        node.Path.EndsWith("issuerSigned/nameSpaces") || node.Path == "/nameSpaces" || node.Path.Contains("valueDigests");

    [Fact]
    public void The_test_decoder_changes_nothing_by_itself()
    {
        Assert.Equal(Credential, CborNode.Decode(Credential).Encode());
        Assert.Equal(Response, CborNode.Decode(Response).Encode());
    }

    [Theory]
    [InlineData("1800")] [InlineData("1817")] [InlineData("190017")] [InlineData("1900ff")] [InlineData("1a0000ffff")] [InlineData("1b00000000ffffffff")] // Unsigned
    [InlineData("3800")] [InlineData("3900ff")] [InlineData("3b00000000ffffffff")] // Negative
    [InlineData("580100")] [InlineData("59000100")] [InlineData("780161")] [InlineData("79000161")] // String sizes
    [InlineData("980100")] [InlineData("b8010000")] [InlineData("d80100")] [InlineData("d9001800")] // Array, map and tag
    [InlineData("8118 01")] [InlineData("a1180100")] [InlineData("c11801")] [InlineData("a1011801")] // Inside others
    [InlineData("5f4100ff")] [InlineData("7f6161ff")] [InlineData("9f00ff")] [InlineData("bf0000ff")] [InlineData("819fff")] [InlineData("a19fff00")] // Indefinite
    [InlineData("a201000100")] [InlineData("a2616100616100")] [InlineData("a281000081 0000")] [InlineData("81a201000100")] // Duplicate keys
    [InlineData("61ff")] [InlineData("62c080")] [InlineData("63eda080")] [InlineData("a161ff00")] [InlineData("8161ff")] // Invalid UTF-8
    [InlineData("f800")] [InlineData("f81f")] [InlineData("1c")] [InlineData("5c")] [InlineData("fc")] [InlineData("ff")] // Reserved
    [InlineData("9bffffffffffffffff")] [InlineData("bbffffffffffffffff")] [InlineData("5bffffffffffffffff")] [InlineData("7bffffffffffffffff")] // Huge sizes
    public void Bad_cbor_is_refused_in_every_map(string hex)
    {
        var maps = OnEveryNode(n => n.IsMap, (node, encode, isResponse) =>
        {
            node.Keys.Add(Text("x"));
            var value = new CborNode();
            value.Become(Hex(hex));
            node.Children.Add(value);
            Assert.Throws<MalformedMdocException>(() => Parse(encode(), isResponse));
        });
        Assert.Equal(11 + 18, maps); // The response holds 7 more maps around the credential.
    }

    [Theory]
    [InlineData("17")] [InlineData("1818")] [InlineData("18ff")] [InlineData("190100")] [InlineData("19ffff")] [InlineData("1a00010000")] [InlineData("1affffffff")]
    [InlineData("1b0000000100000000")] [InlineData("1bffffffffffffffff")] [InlineData("37")] [InlineData("3818")] [InlineData("3bffffffffffffffff")]
    [InlineData("40")] [InlineData("60")] [InlineData("80")] [InlineData("a0")] [InlineData("62c3bc")] [InlineData("c100")] [InlineData("d8184100")] [InlineData("d9010000")]
    [InlineData("f4")] [InlineData("f6")] [InlineData("f7")] [InlineData("e0")] [InlineData("f820")] [InlineData("f93c00")] [InlineData("fa3f800000")] [InlineData("fb3ff0000000000000")]
    [InlineData("a201000200")] [InlineData("a20100613100")] [InlineData("a2010041 0100")]
    public void Good_cbor_in_an_unknown_field_is_accepted(string hex)
    {
        OnEveryNode(n => n.IsMap && !IsOpenMap(n), (node, encode, isResponse) =>
        {
            node.Keys.Add(Text("x"));
            var value = new CborNode();
            value.Become(Hex(hex));
            node.Children.Add(value);
            Parse(encode(), isResponse);
        });
    }

    [Fact]
    public void A_missing_field_is_refused()
    {
        var emptied = new List<string>();
        OnEveryNode(n => n.IsMap && n.Keys.Count > 0, (map, encode, isResponse) =>
        {
            for (var i = 0; i < map.Keys.Count; i++)
            {
                var (key, value) = (map.Keys[i], map.Children[i]);
                map.Keys.RemoveAt(i);
                map.Children.RemoveAt(i);
                var data = encode();
                if (IsOpenMap(map))
                {
                    // Not a field but a claim. Without it there is nothing to prove.
                    Assert.Equal(ProfileViolation.NotOneClaim, Assert.Throws<ProfileViolationException>(() => Check(data, isResponse)).Reason);
                    emptied.Add(value.Path);
                }
                else Assert.Throws<MalformedMdocException>(() => Parse(data, isResponse));
                map.Keys.Insert(i, key);
                map.Children.Insert(i, value);
            }
            Parse(encode(), isResponse); // The control: whole again.
        });
        Assert.Equal(6, emptied.Count);
    }

    [Fact]
    public void A_repeated_field_is_refused() => OnEveryNode(n => n.IsMap && n.Keys.Count > 0, (map, encode, isResponse) =>
    {
        for (var i = 0; i < map.Keys.Count; i++)
        {
            map.Keys.Add(map.Keys[i]);
            map.Children.Add(map.Children[i]);
            Assert.Throws<MalformedMdocException>(() => Parse(encode(), isResponse));
            map.Keys.RemoveAt(map.Keys.Count - 1);
            map.Children.RemoveAt(map.Children.Count - 1);
        }
    });

    [Fact]
    public void A_wrong_type_is_refused_everywhere()
    {
        byte[][] others = [Int(1), Int(-1), Bytes([1]), Text("x"), Cbor.List(), Map(), Tag(99, Int(1)), True, Null, Hex("f93c00")];
        OnEveryNode(n => !n.Path.EndsWith("elementValue"), (node, encode, isResponse) =>
        {
            var major = node.Major;
            foreach (var other in others.Where(o => o[0] >> 5 != major && !(major < 2 && o[0] >> 5 < 2)))
            {
                node.Become(other);
                Assert.Throws<MalformedMdocException>(() => Parse(encode(), isResponse));
            }
        });
    }

    [Theory]
    [InlineData("2026-12-21T00:00:00.0Z")]
    [InlineData("2026-12-21T00:00:00+00:00")]
    [InlineData("2026-12-21T00:00:00")]
    [InlineData("2026-12-21")]
    [InlineData("2026-12-21t00:00:00z")]
    [InlineData(" 2026-12-21T00:00:00Z")]
    [InlineData("2026-13-21T00:00:00Z")]
    [InlineData("2026-02-29T00:00:00Z")]
    [InlineData("2026-12-21T24:00:00Z")]
    [InlineData("")]
    public void Dates_have_one_form(string date)
    {
        foreach (var field in new[] { "signed", "validFrom", "validUntil" })
        {
            var builder = new CredentialBuilder();
            IssuerSigned.Parse(builder.Build());
            builder.Validity.Set(field, Date(date));
            Assert.Throws<MalformedMdocException>(() => IssuerSigned.Parse(builder.Build()));
        }
    }

    [Fact]
    public void A_date_needs_tag_0_and_embedded_cbor_needs_tag_24()
    {
        var date = new CredentialBuilder();
        date.Validity.Set("signed", Tag(1, Text("2026-12-21T00:00:00Z")));
        Assert.Throws<MalformedMdocException>(() => IssuerSigned.Parse(date.Build()));

        var item = new CredentialBuilder();
        item.NameSpaces = Map((Text(CredentialBuilder.Type), Cbor.List(Tag(23, Bytes(item.Item.Encode())))));
        Assert.Throws<MalformedMdocException>(() => IssuerSigned.Parse(item.Build()));

        var payload = new CredentialBuilder();
        payload.Build();
        payload.Payload = Bytes(Tag(23, Bytes(payload.Mso.Encode())));
        Assert.Throws<MalformedMdocException>(() => IssuerSigned.Parse(payload.Build()));
    }

    [Theory]
    [InlineData(31, 32)]
    [InlineData(33, 32)]
    [InlineData(32, 31)]
    [InlineData(32, 33)]
    [InlineData(31, 33)] // Together these are as long as a good key.
    [InlineData(33, 31)]
    [InlineData(0, 64)]
    public void Each_part_of_a_device_key_has_one_size(int x, int y)
    {
        var builder = new CredentialBuilder();
        builder.DeviceKey.Set(-2, Bytes(new byte[32])).Set(-3, Bytes(new byte[32]));
        IssuerSigned.Parse(builder.Build()); // The control: only the size matters here.
        builder.DeviceKey.Set(-2, Bytes(new byte[x])).Set(-3, Bytes(new byte[y]));
        Assert.Throws<MalformedMdocException>(() => IssuerSigned.Parse(builder.Build()));
    }

    [Fact]
    public void A_negative_digest_id_is_refused()
    {
        var item = new CredentialBuilder();
        item.Item.Set("digestID", Int(-1));
        Assert.Throws<MalformedMdocException>(() => IssuerSigned.Parse(item.Build()));

        var signed = new CredentialBuilder { ValueDigests = Map((Text(CredentialBuilder.Type), Map((Int(-1), Bytes(new byte[32]))))) };
        Assert.Throws<MalformedMdocException>(() => IssuerSigned.Parse(signed.Build()));
    }

    [Fact]
    public void A_signature_has_exactly_four_parts() => OnEveryNode(n => n.Path.EndsWith("issuerAuth") || n.Path.EndsWith("deviceSignature"), (node, encode, isResponse) =>
    {
        if (node.Major != 4) return;
        Parse(encode(), isResponse);
        var last = node.Children[3];
        node.Children.Add(last);
        Assert.Throws<MalformedMdocException>(() => Parse(encode(), isResponse));
        node.Children.RemoveRange(3, 2);
        Assert.Throws<MalformedMdocException>(() => Parse(encode(), isResponse));
    });

    [Fact]
    public void Bytes_left_over_are_refused_at_every_level()
    {
        Assert.Throws<MalformedMdocException>(() => IssuerSigned.Parse((byte[])[.. Credential, 0]));
        Assert.Throws<MalformedMdocException>(() => DeviceResponse.Parse((byte[])[.. Response, 0]));
        var embedded = OnEveryNode(n => n.Major == 2 && n.Children.Count == 1, (node, encode, isResponse) =>
        {
            node.Children[0].Become([.. node.Children[0].Encode(), 0]);
            Assert.Throws<MalformedMdocException>(() => Parse(encode(), isResponse));
        });
        Assert.Equal(4 + 6, embedded); // Item, protected header, payload and MSO. The response adds a header and an empty map.
    }

    [Fact]
    public void Nests_16_deep_but_not_17()
    {
        // The field sits in the outer map, which is level 1.
        IssuerSigned.Parse(WithTopField(Nested(15, 0x81)));
        IssuerSigned.Parse(WithTopField(Nested(15, 0xa1)));
        Assert.Throws<MalformedMdocException>(() => IssuerSigned.Parse(WithTopField(Nested(16, 0x81))));
        Assert.Throws<MalformedMdocException>(() => IssuerSigned.Parse(WithTopField(Nested(16, 0xa1))));
        Assert.Throws<MalformedMdocException>(() => IssuerSigned.Parse(WithTopField(Nested(30_000, 0x81))));
        Assert.Throws<MalformedMdocException>(() => IssuerSigned.Parse(Nested(60_000, 0x81)));

        static byte[] Nested(int levels, byte start) =>
            [.. Enumerable.Range(0, levels).SelectMany(_ => start == 0xa1 ? new byte[] { 0xa1, 0x00 } : [start]), 0x00];
    }

    [Fact]
    public void Many_nested_tags_do_not_crash()
    {
        var tags = Enumerable.Repeat((byte)0xc1, 40_000).Append((byte)0).ToArray();
        try { IssuerSigned.Parse(WithTopField(tags)); } catch (MalformedMdocException) { }
        try { IssuerSigned.Parse(tags); } catch (MalformedMdocException) { }
    }

    [Fact]
    public void Large_maps_are_read_quickly()
    {
        // As many different keys as fit. Comparing each with all others would take far longer than the limit.
        var map = Map([.. Enumerable.Range(256, 13_000).Select(i => (Int(i), Int(0)))]);
        var data = WithTopField(map);
        var clock = System.Diagnostics.Stopwatch.StartNew();
        IssuerSigned.Parse(data);
        Assert.InRange(clock.Elapsed.TotalSeconds, 0, 2);
    }

    [Fact]
    public void Allows_64_KiB_but_not_a_byte_more()
    {
        // A padding field takes 1 byte for its type, 2 for its name and 3 for its size.
        byte[] Padded(byte[] message, int size)
        {
            var root = CborNode.Decode(message);
            var padding = new CborNode();
            padding.Become(Bytes(new byte[size - message.Length - 5]));
            root.Keys.Add(Text("x"));
            root.Children.Add(padding);
            var data = root.Encode();
            Assert.Equal(size, data.Length);
            return data;
        }

        IssuerSigned.Parse(Padded(Credential, 65_536));
        DeviceResponse.Parse(Padded(Response, 65_536));
        Assert.Throws<MalformedMdocException>(() => IssuerSigned.Parse(Padded(Credential, 65_537)));
        Assert.Throws<MalformedMdocException>(() => DeviceResponse.Parse(Padded(Response, 65_537)));
    }

    /// <summary>Appendix C.2.1 of RFC 8152.</summary>
    [Fact]
    public void Reads_the_ES256_example_in_the_COSE_standard()
    {
        var message = Hex("d28443a10126a10442313154546869732069732074686520636f6e74656e742e58408eb33e4ca31d1c465ab05aac34cc6b23d58fef5c083106c4"
            + "d25a91aef0b0117e2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916e5a4c345cacb36");
        var key = Hex("bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff20138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e");
        Assert.Equal(0xd2, message[0]); // Tag 18, which our formats leave out.

        var unknown = new List<string>();
        var signed = new CoseSign1(StrictCbor.Open(message.AsMemory(1)), "example", hasCertificate: false, unknown);
        Assert.Equal(-7, signed.Algorithm);
        Assert.Equal(["example.unprotected.4"], unknown);
        Assert.Equal("This is the content.", System.Text.Encoding.ASCII.GetString(signed.Payload!));
        Assert.True(signed.Verify(key, signed.Payload!));
        Assert.False(signed.Verify(key, [.. signed.Payload!, 0]));
        Assert.False(signed.Verify(TestKeys.Issuer.PublicKey, signed.Payload!));
    }

    private static byte[] WithTopField(byte[] value)
    {
        var builder = new CredentialBuilder();
        builder.Top.Set("x", value);
        return builder.Build();
    }

    private static void Check(byte[] data, bool isResponse)
    {
        if (isResponse) DeviceResponse.Parse(data).RequireProfile();
        else IssuerSigned.Parse(data).RequireProfile();
    }
}
