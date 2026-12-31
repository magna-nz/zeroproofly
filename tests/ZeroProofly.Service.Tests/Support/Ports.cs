using System.Net;
using System.Net.Sockets;

namespace ZeroProofly.Service.Tests.Support;

/// <summary>Ports for what a test starts by itself and must tell the port in advance, such as the service or a container.</summary>
internal static class Ports
{
    /// <summary>
    /// Below the ports that the system gives to whoever asks for any port: from 32768 on Linux, and from 49152 on macOS and Windows. A port of the system's
    /// own can go to another test between the moment that it is found and the moment that it is used. No one is given one of these by chance.
    /// </summary>
    public const int First = 20_000, Count = 12_000;

    /// <summary>Where this run begins is by chance, for the runs beside it. Within this run each port is given once, until all were.</summary>
    private static int _next = Random.Shared.Next(Count);

    /// <summary>
    /// A port that is free on the address that will listen, which is this computer's own over IPv4 unless another is given.
    /// On Linux a port that is free on one address can be taken on another, and a listener on every address cannot have that one.
    /// </summary>
    public static int FreePort(IPAddress? address = null)
    {
        address ??= IPAddress.Loopback;
        for (var attempt = 0; attempt < Count; attempt++)
        {
            var port = First + (int)((uint)Interlocked.Increment(ref _next) % Count);
            // Bound as the service binds its own, so that it is a port that the service can have.
            using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            if (address.Equals(IPAddress.IPv6Any)) socket.DualMode = true;
            try
            {
                socket.Bind(new IPEndPoint(address, port));
                return port;
            }
            catch (SocketException e) when (e.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied)
            {
                // Something else has it, or the system keeps it for itself. The next one, then.
            }
        }
        throw new InvalidOperationException($"No port from {First} to {First + Count - 1} is free on {address}.");
    }

    /// <summary>Free ports, as <see cref="FreePort"/> finds one, that all differ.</summary>
    public static int[] FreePorts(int count, IPAddress? address = null) => [.. Enumerable.Range(0, count).Select(_ => FreePort(address))];
}
