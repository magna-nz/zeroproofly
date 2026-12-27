using StackExchange.Redis;
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Trust;
using ZeroProofly.Redis;

namespace Docs;

public static class TrustLists
{
    public static async Task<string> PublishAsync(string bankText, string clubText, MdocClaim member, byte[] privateKey, long sequence)
    {
        var bank = new TrustedIssuer(
            IssuerDescription.Parse(bankText),
            new HashSet<MdocClaim> { MdocClaim.AgeOver18 });
        var club = new TrustedIssuer(
            IssuerDescription.Parse(clubText),
            new HashSet<MdocClaim> { member });

        var now = DateTimeOffset.UtcNow;
        var list = await TrustList.CreateAsync(
            new SoftwareSigningKey(privateKey), // 32 random bytes that you keep secret.
            "https://trust.example",
            sequence, // One more than last time.
            new TrustSnapshot([bank, club], []),
            issuedAt: now,
            expiresAt: now.AddDays(7));
        return list;
    }

    public static void Follow(IServiceCollection services, string redisSettings, byte[] publicKey)
    {
        var store = new RedisTransactionStore(ConnectionMultiplexer.Connect(redisSettings));
        var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });

        services.AddSingleton<ITransactionStore>(store);
        services.AddSingleton<ITrustSource>(new TrustListSource(
            http,
            new Uri("https://trust.example/list.jwt"),
            "https://trust.example",
            publicKey) // 64 bytes, from the publisher.
        {
            History = store,
        });
    }
}
