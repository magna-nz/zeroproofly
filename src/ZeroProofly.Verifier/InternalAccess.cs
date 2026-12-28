using System.Runtime.CompilerServices;

// The hosting package reads the size limit. They are always released together, with the same version.
[assembly: InternalsVisibleTo("ZeroProofly.Verifier.AspNetCore")]
[assembly: InternalsVisibleTo("ZeroProofly.Verifier.Tests")]
[assembly: InternalsVisibleTo("ZeroProofly.EuAge.Tests")]
