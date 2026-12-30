using System.Net;
using Microsoft.Extensions.Primitives;

namespace ZeroProofly.Service.Tests;

/// <summary>
/// Who a call is from (SPEC.md section 14): the last address in the proxy's header that is not a named proxy's, and only if a named proxy sent the call.
/// The tests with a running service are in <see cref="ServiceAttackTests"/> and <see cref="ProxyTests"/>. These are for the reading alone.
/// </summary>
public class VisitorAddressTests
{
    private static string Read(string caller, string header, string proxies) => VisitorAddress.Read(IPAddress.Parse(caller),
        new StringValues(header.Split('|', StringSplitOptions.RemoveEmptyEntries)), [.. proxies.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(IPNetwork.Parse)]).ToString();

    /// <param name="header">The headers of the request, with | between them.</param>
    [Theory]
    // With no proxy named, or a caller that is not one, the header is not read.
    [InlineData("10.0.0.5", "203.0.113.5", "", "10.0.0.5")]
    [InlineData("10.0.0.6", "203.0.113.5", "10.0.0.5/32", "10.0.0.6")]
    [InlineData("10.1.0.5", "203.0.113.5", "10.0.0.0/16", "10.1.0.5")]
    [InlineData("::1", "203.0.113.5", "127.0.0.1/32", "::1")]
    [InlineData("127.0.0.1", "203.0.113.5", "::1/128", "127.0.0.1")]
    // A named proxy is believed about the last address, and about no more than that.
    [InlineData("10.0.0.5", "203.0.113.5", "10.0.0.5/32", "203.0.113.5")]
    [InlineData("10.0.0.5", "198.51.100.1, 203.0.113.5", "10.0.0.5/32", "203.0.113.5")]
    [InlineData("10.0.0.5", "10.0.0.5, 203.0.113.5", "10.0.0.5/32", "203.0.113.5")]
    [InlineData("10.0.0.5", "", "10.0.0.5/32", "10.0.0.5")]
    [InlineData("2001:db8::5", "198.51.100.1, 2001:db8:1::9", "2001:db8::/64", "2001:db8:1::9")]
    // Several proxies in a row, when each is named.
    [InlineData("10.0.0.5", "198.51.100.1, 203.0.113.5, 192.0.2.7", "10.0.0.5/32 192.0.2.0/24", "203.0.113.5")]
    [InlineData("10.0.0.5", "198.51.100.1, 203.0.113.5, 192.0.2.7", "10.0.0.5/32", "192.0.2.7")]
    [InlineData("10.0.0.5", "192.0.2.8, 192.0.2.7", "10.0.0.5/32 192.0.2.0/24", "192.0.2.8")] // Nothing but proxies: the first of them.
    // Several headers are read as one, in the order they came in.
    [InlineData("10.0.0.5", "198.51.100.1|203.0.113.5", "10.0.0.5/32", "203.0.113.5")]
    [InlineData("10.0.0.5", "198.51.100.1, 203.0.113.5|192.0.2.7", "10.0.0.5/32 192.0.2.0/24", "203.0.113.5")]
    // An address may have a port, and an empty part is passed over.
    [InlineData("10.0.0.5", "203.0.113.5:4711", "10.0.0.5/32", "203.0.113.5")]
    [InlineData("10.0.0.5", "[2001:db8::7]:443", "10.0.0.5/32", "2001:db8::7")]
    [InlineData("10.0.0.5", " 203.0.113.5 , ,", "10.0.0.5/32", "203.0.113.5")]
    // What is not an address ends the reading. Nothing before it is believed.
    [InlineData("10.0.0.5", "203.0.113.5, unknown", "10.0.0.5/32", "10.0.0.5")]
    [InlineData("10.0.0.5", "203.0.113.5, _hidden, 192.0.2.7", "10.0.0.5/32 192.0.2.0/24", "192.0.2.7")]
    [InlineData("10.0.0.5", "203.0.113.5, proxy.example", "10.0.0.5/32", "10.0.0.5")]
    // An IPv4 address that is written as IPv6 is that IPv4 address: as a caller, in the header, and as what is given back.
    [InlineData("::ffff:10.0.0.5", "203.0.113.5", "10.0.0.5/32", "203.0.113.5")]
    [InlineData("::ffff:10.0.0.6", "203.0.113.5", "10.0.0.5/32", "10.0.0.6")]
    [InlineData("10.0.0.5", "198.51.100.1, ::ffff:203.0.113.5", "10.0.0.5/32", "203.0.113.5")]
    [InlineData("10.0.0.5", "198.51.100.1, [::ffff:203.0.113.5]:80", "10.0.0.5/32", "203.0.113.5")]
    [InlineData("10.0.0.5", "198.51.100.1, 203.0.113.5, ::ffff:192.0.2.7", "10.0.0.5/32 192.0.2.0/24", "203.0.113.5")]
    // And no IPv6 network holds it, whatever its size.
    [InlineData("::ffff:10.0.0.5", "203.0.113.5", "2001:db8::/33 2001:db8::/65 ::/97 ::/7 ::/80", "10.0.0.5")]
    [InlineData("10.0.0.5", "198.51.100.1, ::ffff:100.64.0.9", "10.0.0.5/32 2001:db8::/33 ::/97 ::/7", "100.64.0.9")]
    public void The_visitor_is_the_last_address_that_is_not_a_named_proxys(string caller, string header, string proxies, string visitor) =>
        Assert.Equal(visitor, Read(caller, header, proxies));

    /// <summary>A network holds an address if their first bits are the same, as many as the network's size says. Compared with doing that by hand.</summary>
    [Fact]
    public void A_network_holds_the_addresses_with_its_first_bits_and_no_others()
    {
        var random = new Random(14);
        var (inside, outside) = (0, 0);
        foreach (var size in new[] { 4, 16 })
        {
            for (var i = 0; i < 20_000; i++)
            {
                var address = new byte[size];
                random.NextBytes(address);
                if (size == 16 && i % 4 == 0) Array.Clear(address, 0, random.Next(1, 16)); // Many zeros first, as in ::1 or ::10.0.0.5.
                if (size == 16 && address.AsSpan(0, 10).IndexOfAnyExcept((byte)0) < 0 && address[10] == 0xff && address[11] == 0xff) continue; // Written as IPv6: tested above.
                var bits = random.Next(0, size * 8 + 1);
                // The network that holds the address, and in every other round its neighbour, which does not.
                var start = (byte[])address.Clone();
                for (var bit = bits; bit < size * 8; bit++) start[bit / 8] &= (byte)~(0x80 >> (bit % 8));
                var isNeighbour = i % 2 == 1 && bits > 0;
                if (isNeighbour) start[(bits - 1) / 8] ^= (byte)(0x80 >> ((bits - 1) % 8));

                var network = new IPNetwork(new IPAddress(start), bits);
                Assert.Equal(!isNeighbour, VisitorAddress.Holds(network, new IPAddress(address)));
                // And through the reading: only a caller in the network is believed.
                Assert.Equal(isNeighbour ? new IPAddress(address) : IPAddress.Parse("203.0.113.5"), VisitorAddress.Read(new IPAddress(address), "203.0.113.5", [network]));
                _ = isNeighbour ? outside++ : inside++;
            }
        }
        Assert.True(inside > 10_000 && outside > 10_000);
    }

    /// <summary>An IPv4 network holds no IPv6 address, and the other way round, also where the bits are the same.</summary>
    [Fact]
    public void A_network_of_one_kind_holds_no_address_of_the_other()
    {
        Assert.False(VisitorAddress.Holds(IPNetwork.Parse("0.0.0.0/8"), IPAddress.Parse("::1")));
        Assert.False(VisitorAddress.Holds(IPNetwork.Parse("10.0.0.0/8"), IPAddress.Parse("a00::")));
        Assert.False(VisitorAddress.Holds(IPNetwork.Parse("::/8"), IPAddress.Parse("0.0.0.1")));
        Assert.False(VisitorAddress.Holds(IPNetwork.Parse("a00::/8"), IPAddress.Parse("10.0.0.1")));
        Assert.True(VisitorAddress.Holds(IPNetwork.Parse("10.0.0.0/8"), IPAddress.Parse("10.255.255.255")));
        Assert.True(VisitorAddress.Holds(IPNetwork.Parse("a00::/8"), IPAddress.Parse("aff:ffff::1")));
    }
}
