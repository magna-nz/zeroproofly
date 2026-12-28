using ZeroProofly.Core.Keys;

namespace Docs;

public static class Keys
{
    public static async Task PrintAsync()
    {
        // For a verifier: its host.
        Console.WriteLine(await NewKey.ForVerifierAsync("shop.example"));

        // For an issuer: its name, and the document type of its facts.
        Console.WriteLine(await NewKey.ForIssuerAsync("Example Bank", "eu.europa.ec.av.1"));
        Console.WriteLine(await NewKey.ForIssuerAsync("Example Club", "example.club.facts.1"));
    }

    public static async Task PrintReplacementAsync()
    {
        Console.WriteLine(await NewKey.ForVerifierAsync("shop.example", isReplacement: true));
        Console.WriteLine(await NewKey.ForIssuerAsync("Example Bank", "eu.europa.ec.av.1", isReplacement: true));
    }
}
