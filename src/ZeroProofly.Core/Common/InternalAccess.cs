using System.Runtime.CompilerServices;

[assembly: InternalsVisibleTo("ZeroProofly.Core.Tests")]

// These libraries share a few small helpers. They are always released together, with the same version.
[assembly: InternalsVisibleTo("ZeroProofly.Issuer")]
[assembly: InternalsVisibleTo("ZeroProofly.Issuer.AspNetCore")]
[assembly: InternalsVisibleTo("ZeroProofly.Verifier")]
[assembly: InternalsVisibleTo("ZeroProofly.Verifier.AspNetCore")]
[assembly: InternalsVisibleTo("ZeroProofly.Verifier.Tests")]
[assembly: InternalsVisibleTo("ZeroProofly.Testing")]
[assembly: InternalsVisibleTo("ZeroProofly.Testing.Tests")]
[assembly: InternalsVisibleTo("ZeroProofly.Attacks.Tests")]
[assembly: InternalsVisibleTo("ZeroProofly.AspNetCore.Tests")]
[assembly: InternalsVisibleTo("ZeroProofly.Issuer.Tests")]
[assembly: InternalsVisibleTo("ZeroProofly.Redis.Tests")]

// The programs in interop/, which play the part of a wallet too. Never published.
[assembly: InternalsVisibleTo("ZeroProofly.Interop")]
[assembly: InternalsVisibleTo("ZeroProofly.Interop.Android")]
