using System.Net;
using System.Net.Sockets;
using ZeroProofly.Service.Tests.Support;

namespace ZeroProofly.Service.Tests;

/// <summary>The ports that these tests listen on. The service refuses to start with one port for both listeners, so a test must not give it the same one twice.</summary>
public class PortTests
{
    /// <summary>
    /// So many that on Linux some would be the same if each were free again before the next is found. They are on ::1, where few other tests
    /// listen, so that this does not take a port that another test has just found.
    /// </summary>
    [Fact]
    public void Ports_that_are_found_together_all_differ()
    {
        Assert.SkipUnless(Socket.OSSupportsIPv6, "This computer has no IPv6.");
        var ports = World.FreePorts(500, IPAddress.IPv6Loopback);
        Assert.Equal(500, ports.Length);
        Assert.Distinct(ports);
    }
}
