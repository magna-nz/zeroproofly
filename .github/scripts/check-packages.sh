#!/usr/bin/env bash
# check-packages.sh <folder of packages>
# Fails if anything in the packages is missing or wrong, or if new apps that install them cannot build and run.
# On your own computer, pack with -p:ContinuousIntegrationBuild=true first, as GitHub does.
set -euo pipefail
packages=$(cd "$1" && pwd)
cd "$(dirname "$0")/../.."
cache=$(dotnet nuget locals global-packages --list | sed 's/^global-packages: //')
dotnet run .github/scripts/check-packages.cs -- "$packages" "$cache"

work=$(mktemp -d)
started=()
trap 'kill ${started[@]+"${started[@]}"} 2> /dev/null || true; rm -rf "$work"' EXIT
version=$(sed -n 's/.*<Version>\(.*\)<\/Version>.*/\1/p' Directory.Build.props)

# Ours may come only from the folder, so that a published version cannot stand in for one that is broken. The rest was downloaded to pack them.
cat > "$work/NuGet.config" <<XML
<configuration>
  <packageSources><clear /><add key="built" value="$packages" /><add key="downloaded" value="$cache" /></packageSources>
  <packageSourceMapping>
    <clear />
    <packageSource key="built"><package pattern="ZeroProofly.*" /></packageSource>
    <packageSource key="downloaded"><package pattern="*" /></packageSource>
  </packageSourceMapping>
  <fallbackPackageFolders><clear /></fallbackPackageFolders>
</configuration>
XML

# RestorePackagesPath, because the usual folder would keep these packages and use them in place of the published ones.
cat > "$work/Directory.Build.props" <<XML
<Project>
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
    <RestorePackagesPath>$work/installed</RestorePackagesPath>
  </PropertyGroup>
</Project>
XML

# The samples, with our packages in place of our projects.
for sample in Over18 Issuer Website; do
  mkdir "$work/$sample"
  cp samples/$sample/*.cs "$work/$sample"
  [ $sample = Over18 ] || cp samples/$sample/appsettings*.json "$work/$sample"
  sed "s|<ProjectReference Include=\"../../src/[^/]*/\(.*\)\.csproj\" />|<PackageReference Include=\"\1\" Version=\"$version\" />|" "samples/$sample/$sample.csproj" > "$work/$sample/$sample.csproj"
  ! grep ProjectReference "$work/$sample/$sample.csproj" || { echo "::error::$sample still uses a project"; exit 1; }
done

# A console app without ASP.NET Core.
mkdir "$work/Console"
cat > "$work/Console/Console.csproj" <<XML
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><OutputType>Exe</OutputType></PropertyGroup>
  <ItemGroup>
    <PackageReference Include="ZeroProofly.Issuer" Version="$version" />
    <PackageReference Include="ZeroProofly.Verifier" Version="$version" />
    <PackageReference Include="ZeroProofly.Testing" Version="$version" />
  </ItemGroup>
</Project>
XML
cat > "$work/Console/Program.cs" <<'CS'
using ZeroProofly.Core;
using ZeroProofly.Core.Crypto;
using ZeroProofly.Core.Keys;
using ZeroProofly.Core.Rules;
using ZeroProofly.Core.Trust;
using ZeroProofly.Issuer.OpenId;
using ZeroProofly.Testing;
using ZeroProofly.Verifier.OpenId;

var fact = Fact.AgeAtLeast(18);
var bank = Read(await NewKey.ForIssuerAsync("Example Bank", fact.Claim.DocType));
var shop = Read(await NewKey.ForVerifierAsync("shop.example"));
var secrets = new StaticSecretSource(new Dictionary<string, IReadOnlyList<byte[]>> { ["zeroproofly-nonce-keys"] = [new byte[32]] });
var issuer = new OpenIdIssuer(new() { IssuerId = "https://id.example", Facts = [fact] }, new StaticKeyRing(bank), secrets, new Users(), new InMemoryTransactionStore());
var trust = new StaticTrustSource(new([new(await issuer.GetDescriptionAsync(), new HashSet<MdocClaim> { fact.Claim })], []));
var site = new OpenIdVerifier(new()
{
    Host = "shop.example", RequestUriBase = "https://shop.example/q", ResponseUriBase = "https://shop.example/a", ReturnUri = "https://shop.example/", Proofs = new PretendProofs(),
}, new StaticKeyRing(shop), trust, new InMemoryTransactionStore());

Console.WriteLine((await issuer.CreateOfferAsync("alice", fact.Id))!.Link);
Console.WriteLine((await site.CreateRequestAsync("session", ProofPolicy.Require(fact.Claim), ProofFlow.SameDevice)).Link);

static CertifiedKey Read(NewKey key) => new(new SoftwareSigningKey(Convert.FromBase64String(key.Key)), Convert.FromBase64String(key.Certificate));

class Users : IAttributeSource
{
    public Task<UserAttributes?> GetAsync(string userId, CancellationToken ct = default) =>
        Task.FromResult<UserAttributes?>(new UserAttributes().Set("birth_date", new DateOnly(1990, 1, 1)));
}
CS

# Checks a stored real proof on Linux x64, and must say what to do on any other system.
mkdir "$work/Real"
cat > "$work/Real/Real.csproj" <<XML
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><OutputType>Exe</OutputType></PropertyGroup>
  <ItemGroup><PackageReference Include="ZeroProofly.Longfellow" Version="$version" /><PackageReference Include="ZeroProofly.EuAge" Version="$version" /><PackageReference Include="ZeroProofly.EuAge.Issuer" Version="$version" /></ItemGroup>
</Project>
XML
cat > "$work/Real/Program.cs" <<'CS'
using System.Runtime.InteropServices;
using ZeroProofly.EuAge;
using ZeroProofly.EuAge.Issuer;
using ZeroProofly.Issuer.OpenId;
using ZeroProofly.Longfellow;

Console.WriteLine($"Reads the EU list at {EuAgeList.Live.Address}, signed by one of {EuAgeList.Live.Signers.Count} certificates");
Console.WriteLine($"Issues {EuAgeIssuerOptions.ConfigurationId} to wallets attested by {EuAgeAppIssuing.TrustedAttestersSetting}");
var canCheckProofs = OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64;
try
{
    Console.WriteLine($"Checks {string.Join(", ", new LongfellowProofs().SystemIds)}");
    return canCheckProofs ? 0 : 1;
}
catch (PlatformNotSupportedException e)
{
    Console.WriteLine(e.Message);
    return !canCheckProofs && e.Message.Contains("PretendProofs") ? 0 : 1;
}
CS

for app in Console Over18 Issuer Website Real; do dotnet build "$work/$app" --nologo -v quiet; done
for package in "$packages"/*.nupkg; do
  file=$(basename "$package" | tr '[:upper:]' '[:lower:]')
  id=${file%".$(tr '[:upper:]' '[:lower:]' <<< "$version").nupkg"}
  cmp "$package" "$work/installed/$id/$(tr '[:upper:]' '[:lower:]' <<< "$version")/$file" || { echo "::error::The apps did not install $(basename "$package")"; exit 1; }
done

(cd "$work/Console" && dotnet run --no-build)
(cd "$work/Over18" && dotnet run --no-build)
(cd "$work/Real" && dotnet run --no-build) || { echo "::error::ZeroProofly.Longfellow does not work"; exit 1; }

# start <app> <settings>: runs a web app, and sets $address to where it is.
start() {
  local app=$1; shift
  : > "$work/$app.log" # Before the app starts, because the loop may read it first.
  (cd "$work/$app" && exec dotnet "bin/Debug/net10.0/$app.dll" --environment Development --urls http://127.0.0.1:0 "$@") > "$work/$app.log" 2>&1 &
  started+=($!)
  for _ in $(seq 60); do
    address=$(sed -n 's/.*Now listening on: //p' "$work/$app.log")
    [ -z "$address" ] || return 0
    sleep 0.5
  done
  cat "$work/$app.log"; echo "::error::$app did not start"; return 1
}
start Issuer
[ "$(curl -sS --fail --max-time 30 "$address/health")" = Healthy ] || { echo "::error::Issuer is not healthy"; exit 1; }
description=$(curl -sS --fail --max-time 30 "$address/for-verifiers")
start Website --ZeroProofly:Verifier:Issuers:ExampleBank "$description"
[ "$(curl -sS --fail --max-time 30 "$address/health")" = Healthy ] || { echo "::error::Website is not healthy"; exit 1; }
wallet=$(curl -sS --fail --max-time 30 -X POST -o /dev/null -w '%{redirect_url}' "$address/age-check")
[[ $wallet == *request_uri=* ]] || { echo "::error::Website sent the visitor to \"$wallet\", not to a wallet"; exit 1; }
echo "Packages $version OK"
