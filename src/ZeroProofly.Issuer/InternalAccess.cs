using System.Runtime.CompilerServices;

// The hosting package reads the size limits, and checks the token before the body. They are always released together, with the same version.
[assembly: InternalsVisibleTo("ZeroProofly.Issuer.AspNetCore")]
[assembly: InternalsVisibleTo("ZeroProofly.Issuer.Tests")]
