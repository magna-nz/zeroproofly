using System.Net;
using System.Net.Sockets;
using ZeroProofly.Service.Tests.Support;

namespace ZeroProofly.Service.Tests;

/// <summary>The ports that these tests listen on. The service refuses to start with one port for both listeners, so a test must not give it the same one twice.</summary>
public class PortTests
{
    /// <summary>They are on ::1, where few other tests listen, so that this does not take a port that another test has just found.</summary>
    [Fact]
    public void Ports_that_are_found_together_all_differ()
    {
        Assert.SkipUnless(Socket.OSSupportsIPv6, "This computer has no IPv6.");
        var ports = Ports.FreePorts(500, IPAddress.IPv6Loopback);
        Assert.Equal(500, ports.Length);
        Assert.Distinct(ports);
    }

    /// <summary>
    /// Banks, fronts and other tests ask the system for any port. If it could give them one that a test has just found, the service of that test would
    /// not start, by chance.
    /// </summary>
    [Fact]
    public void The_system_gives_none_of_them_to_another_listener()
    {
        var found = Ports.FreePorts(20);
        var others = new List<TcpListener>();
        try
        {
            for (var i = 0; i < 100; i++)
            {
                others.Add(new TcpListener(IPAddress.Loopback, 0));
                others[^1].Start();
            }
            Assert.All(others, other => Assert.NotInRange(((IPEndPoint)other.LocalEndpoint).Port, Ports.First, Ports.First + Ports.Count - 1));
            Assert.All(found, port => Assert.InRange(port, Ports.First, Ports.First + Ports.Count - 1));
        }
        finally
        {
            foreach (var other in others) other.Dispose();
        }
    }
}
