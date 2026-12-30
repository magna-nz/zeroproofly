using System.Net;
using Microsoft.Extensions.Primitives;

namespace ZeroProofly.Service;

/// <summary>
/// Who a call is from, for the rate limit (SPEC.md section 14). A visitor's address is taken from the proxy's header only when the call comes from a proxy
/// that the settings name.
/// <para>
/// The service reads the header itself, so that one kind of address is read in one way. A listener on every address gets an IPv4 caller as an IPv6
/// address, <c>::ffff:10.0.0.5</c>, and a proxy with such a listener writes a visitor in that way too. Section 14 says that such an address is the IPv4
/// address, and that no IPv6 network holds it. So here each address is first read as what it is, and then IPv4 is compared with IPv4 only, and IPv6 with
/// IPv6, bit by bit. The tests in <c>ServiceAttackTests</c> and <c>VisitorAddressTests</c> hold this in place: keep them when this is changed.
/// </para>
/// </summary>
public static class VisitorAddress
{
    public const string Header = "X-Forwarded-For";

    /// <summary>An IPv4 address that is written as IPv6, <c>::ffff:10.0.0.5</c>, is that IPv4 address. Any other address is itself.</summary>
    public static IPAddress Plain(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    }

    /// <summary>Whether the address is in the network: the same kind of address, and the same first bits.</summary>
    /// <param name="network">As the settings give it: never an IPv4 network that is written as IPv6.</param>
    /// <param name="address">In its plain form.</param>
    public static bool Holds(IPNetwork network, IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (network.BaseAddress.AddressFamily != address.AddressFamily) return false;
        var (start, bytes) = (network.BaseAddress.GetAddressBytes(), address.GetAddressBytes());
        for (var bit = 0; bit < network.PrefixLength; bit++)
        {
            if (((start[bit / 8] ^ bytes[bit / 8]) & (0x80 >> (bit % 8))) != 0) return false;
        }
        return true;
    }

    /// <summary>
    /// The visitor: the last address in the header that is not a named proxy's. Each proxy adds the address that called it after whatever was there, so
    /// the header is read from its end, and an address is believed only if a named proxy passed it on. What a visitor wrote into the header is before all
    /// of that, and is never reached. With no proxy named, or a caller that is not one, the header is not read, and the visitor is the caller.
    /// </summary>
    /// <param name="caller">Where the connection came from.</param>
    /// <param name="header">Every <c>X-Forwarded-For</c> header of the request, in the order they came in.</param>
    /// <param name="proxies">From the settings.</param>
    public static IPAddress Read(IPAddress caller, StringValues header, IReadOnlyList<IPNetwork> proxies)
    {
        ArgumentNullException.ThrowIfNull(proxies);
        var visitor = Plain(caller);
        if (proxies.Count == 0) return visitor;
        var passedOn = header.SelectMany(line => (line ?? "").Split(',')).Select(text => text.Trim()).Where(text => text.Length > 0).ToArray();
        for (var i = passedOn.Length - 1; i >= 0 && proxies.Any(proxy => Holds(proxy, visitor)); i--)
        {
            // An address may have a port. Anything else ends the reading: what a proxy could not write, nobody can be believed about.
            if (!IPEndPoint.TryParse(passedOn[i], out var next)) break;
            visitor = Plain(next.Address);
        }
        return visitor;
    }
}
