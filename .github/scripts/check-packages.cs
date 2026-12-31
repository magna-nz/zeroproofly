// dotnet run .github/scripts/check-packages.cs -- <folder of packages> <NuGet's folder of downloaded packages>
// Run from the root of the repo, by check-packages.sh. Reads the packages without installing them, and fails if anything in them is missing, wrong or not meant to be public.
#:property PublishAot=false
using System.Collections.Immutable;
using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;

const string Repository = "magna-nz/zeroproofly";
var sourceLinkKind = new Guid("CC110556-A091-4D38-9FEC-25AB9A351A6A");
var embeddedSourceKind = new Guid("0E8A571B-6926-466E-B4AD-8AB04611F5FE");

var folder = args[0];
var failures = 0;
var settings = XDocument.Load("Directory.Build.props");
var version = settings.Descendants("Version").Single().Value;
var commit = Encoding.UTF8.GetString(Git("rev-parse", "HEAD") ?? throw new InvalidOperationException("Not in a Git repo.")).Trim();
var projects = Directory.GetFiles("src", "*.csproj", SearchOption.AllDirectories).Order(StringComparer.Ordinal).ToDictionary(p => Path.GetFileNameWithoutExtension(p), XDocument.Load);
var names = projects.Keys.ToArray();

// The page on nuget.org lists the packages, so a new project in src cannot be published by accident.
var listed = File.ReadLines("src/nuget/README.md").Where(l => l.StartsWith('|')).SelectMany(l => Regex.Matches(l.Split('|')[1], "`(ZeroProofly[^`]*)`")).Select(m => m.Groups[1].Value);
Same("Packages in src/nuget/README.md", names, listed);
Same("Files", names.SelectMany(n => new[] { $"{n}.{version}.nupkg", $"{n}.{version}.snupkg" }), Directory.GetFiles(folder, "*", SearchOption.AllDirectories).Select(f => Path.GetRelativePath(folder, f)));
if (failures > 0) return 1;

foreach (var (name, project) in projects)
{
    using var package = ZipFile.OpenRead(Path.Combine(folder, $"{name}.{version}.nupkg"));
    using var symbols = ZipFile.OpenRead(Path.Combine(folder, $"{name}.{version}.snupkg"));
    Same($"{name}: files in the package", ["README.md", "icon.png", $"lib/net10.0/{name}.dll", $"lib/net10.0/{name}.xml"], Contents(package, name));
    Same($"{name}: files in the symbols", [$"lib/net10.0/{name}.pdb"], Contents(symbols, name));
    if (failures > 0) return 1;
    foreach (var file in new[] { "README.md", "icon.png" })
        Check(Read(package, file).AsSpan().SequenceEqual(File.ReadAllBytes($"src/nuget/{file}")), $"{name}: {file} is not the one in src/nuget");
    NoPrivatePaths(name, package);
    NoPrivatePaths($"{name} symbols", symbols);
    CheckDescription(name, project, XDocument.Load(new MemoryStream(Read(package, $"{name}.nuspec"))).Root!);
    var symbolsAbout = XDocument.Load(new MemoryStream(Read(symbols, $"{name}.nuspec"))).Descendants().Where(e => e.Name.LocalName is "id" or "version").Select(e => e.Value);
    Same($"{name}: id and version of the symbols", [name, version], symbolsAbout);
    CheckCode(name, Read(package, $"lib/net10.0/{name}.dll"), Read(symbols, $"lib/net10.0/{name}.pdb"));
    CheckStatic(name, project, Read(package, $"lib/net10.0/{name}.dll"));
}
if (failures > 0) return 1;
Console.WriteLine($"{names.Length} packages of version {version} look right.");
return 0;

void CheckDescription(string name, XDocument project, XElement nuspec)
{
    XNamespace ns = nuspec.Name.Namespace;
    var about = nuspec.Element(ns + "metadata")!;
    string Text(string element) => about.Element(ns + element)?.Value ?? "";
    Equal($"{name}: id", name, Text("id"));
    Equal($"{name}: version", version, Text("version"));
    Equal($"{name}: licence", "expression MIT", $"{about.Element(ns + "license")?.Attribute("type")?.Value} {Text("license")}");
    Equal($"{name}: readme", "README.md", Text("readme"));
    Equal($"{name}: icon", "icon.png", Text("icon"));
    Equal($"{name}: release notes", $"https://github.com/{Repository}/releases/tag/v{version}", Text("releaseNotes"));
    Equal($"{name}: description", project.Descendants("Description").SingleOrDefault()?.Value ?? "one in the project", Text("description"));
    foreach (var element in new[] { "authors", "projectUrl", "tags" }) Check(Text(element) != "", $"{name}: no {element}");
    var repository = about.Element(ns + "repository");
    Equal($"{name}: repository", $"https://github.com/{Repository} {commit}", $"{repository?.Attribute("url")?.Value} {repository?.Attribute("commit")?.Value}");

    // Ours must be exactly this version, because the packages use each other's internals.
    var expected = project.Descendants("ProjectReference").Select(r => $"{Path.GetFileNameWithoutExtension(r.Attribute("Include")!.Value)} [{version}]")
        .Concat(project.Descendants("PackageReference").Select(r => (Id: r.Attribute("Include")!.Value, Version: r.Attribute("Version")!.Value))
            .Select(r => r.Id.StartsWith("ZeroProofly", StringComparison.OrdinalIgnoreCase) ? $"{r.Id} [{version}]" : $"{r.Id} {r.Version}"));
    Same($"{name}: dependencies", expected, about.Descendants(ns + "dependency").Select(d => $"{d.Attribute("id")!.Value} {d.Attribute("version")!.Value}"));
    Same($"{name}: frameworks", project.Descendants("FrameworkReference").Select(r => r.Attribute("Include")!.Value), about.Descendants(ns + "frameworkReference").Select(r => r.Attribute("name")!.Value));
    Same($"{name}: targets", ["net10.0"], about.Descendants(ns + "group").Select(g => g.Attribute("targetFramework")!.Value).Distinct());
}

void CheckCode(string name, byte[] dll, byte[] pdb)
{
    using var code = new PEReader(new MemoryStream(dll));
    var assembly = code.GetMetadataReader();
    Equal($"{name}: assembly", $"{name} {version.Split('-')[0]}.0", $"{assembly.GetString(assembly.GetAssemblyDefinition().Name)} {assembly.GetAssemblyDefinition().Version}");
    var file = Path.GetTempFileName();
    File.WriteAllBytes(file, dll);
    Equal($"{name}: version in the code", $"{version}+{commit}", FileVersionInfo.GetVersionInfo(file).ProductVersion);
    File.Delete(file);

    using var provider = MetadataReaderProvider.FromPortablePdbStream(new MemoryStream(pdb));
    var symbols = provider.GetMetadataReader();
    var link = code.ReadDebugDirectory().Single(d => d.Type == DebugDirectoryEntryType.CodeView);
    var id = new BlobContentId(symbols.DebugMetadataHeader!.Id);
    Check(code.ReadCodeViewDebugDirectoryData(link).Guid == id.Guid && link.Stamp == id.Stamp, $"{name}: the symbols are for other code");

    // A debugger fetches each file from GitHub, at this commit. Files that the compiler wrote are not there, so the symbols must hold them.
    var sourceLinks = Information(symbols, EntityHandle.ModuleDefinition, sourceLinkKind).Select(Encoding.UTF8.GetString);
    Same($"{name}: source link", [$$$"""{"documents":{"/_/*":"https://raw.githubusercontent.com/{{{Repository}}}/{{{commit}}}/*"}}"""], sourceLinks);
    var found = 0;
    foreach (var handle in symbols.Documents)
    {
        var document = symbols.GetDocument(handle);
        var path = symbols.GetString(document.Name);
        var local = path.StartsWith("/_/", StringComparison.Ordinal) ? path[3..] : "";
        if (!local.StartsWith($"src/{name}/", StringComparison.Ordinal) && !local.StartsWith("src/Shared/", StringComparison.Ordinal)) Fail($"{name}: has code from {path}");
        else if (local.StartsWith($"src/{name}/obj/", StringComparison.Ordinal))
        {
            var source = Information(symbols, handle, embeddedSourceKind).SingleOrDefault();
            if (source is null) Fail($"{name}: the symbols do not hold {path}");
            else NoPrivatePath($"{name}: {path}", Unpack(source));
        }
        else if (Git("show", $"HEAD:{local}") is { } committed && SHA256.HashData(committed).AsSpan().SequenceEqual(symbols.GetBlobBytes(document.Hash))) found++;
        else Fail($"{name}: {path} is not the same in the last commit. Commit it, and pack again");
    }
    Check(found > 0, $"{name}: the symbols name no source files");
}

// Code that was compiled against the last release cannot call a method that was static and no longer is, or the other way round. dotnet pack compares the
// packages with that release and does not see this. It does see a method that is gone, or whose parameters or result have other types.
void CheckStatic(string name, XDocument project, byte[] dll)
{
    var last = (project.Descendants("PackageValidationBaselineVersion").SingleOrDefault() ?? settings.Descendants("PackageValidationBaselineVersion").Single()).Value;
    if (last == "") return; // A new package, with no release yet.
    var id = name.ToLowerInvariant();
    using var released = ZipFile.OpenRead(Path.Combine(args[1], id, last, $"{id}.{last}.nupkg")); // dotnet pack downloaded it.
    var (before, now) = (Methods(Read(released, $"lib/net10.0/{name}.dll")), Methods(dll));
    foreach (var (method, isStatic) in before.Where(m => now.Contains((m.Method, !m.IsStatic)) && !now.Contains(m)))
        Fail($"{name}: {method} was {(isStatic ? "" : "not ")}static in {last}, and now is{(isStatic ? " not" : "")}. Code that uses {last} cannot call it any more");
}

// Every method that other code can call, with the types of its parameters and result. That includes the methods that a property is made of.
static HashSet<(string Method, bool IsStatic)> Methods(byte[] dll)
{
    using var file = new PEReader(new MemoryStream(dll));
    var code = file.GetMetadataReader();
    var names = new TypeNames();
    var methods = new HashSet<(string, bool)>();
    foreach (var type in code.TypeDefinitions.Where(type => IsVisible(code.GetTypeDefinition(type))))
    {
        foreach (var method in code.GetTypeDefinition(type).GetMethods().Select(code.GetMethodDefinition))
        {
            if ((method.Attributes & MethodAttributes.MemberAccessMask) is not (MethodAttributes.Public or MethodAttributes.Family or MethodAttributes.FamORAssem)) continue;
            var signature = method.DecodeSignature(names, null);
            var generic = signature.GenericParameterCount > 0 ? $"`{signature.GenericParameterCount}" : "";
            methods.Add(($"{signature.ReturnType} {names.GetTypeFromDefinition(code, type, 0)}.{code.GetString(method.Name)}{generic}({string.Join(", ", signature.ParameterTypes)})",
                method.Attributes.HasFlag(MethodAttributes.Static)));
        }
    }
    return methods;

    bool IsVisible(TypeDefinition type) => (type.Attributes & TypeAttributes.VisibilityMask) switch
    {
        TypeAttributes.Public => true,
        TypeAttributes.NestedPublic or TypeAttributes.NestedFamily or TypeAttributes.NestedFamORAssem => IsVisible(code.GetTypeDefinition(type.GetDeclaringType())),
        _ => false,
    };
}

static IEnumerable<byte[]> Information(MetadataReader symbols, EntityHandle parent, Guid kind) =>
    symbols.GetCustomDebugInformation(parent).Select(symbols.GetCustomDebugInformation).Where(i => symbols.GetGuid(i.Kind) == kind).Select(i => symbols.GetBlobBytes(i.Value));

// Everything except what NuGet itself always adds.
static IEnumerable<string> Contents(ZipArchive zip, string name) => zip.Entries.Select(e => e.FullName).Where(f =>
    f != $"{name}.nuspec" && f != "_rels/.rels" && f != "[Content_Types].xml" && !Regex.IsMatch(f, "^package/services/metadata/core-properties/[0-9a-z]+\\.psmdcp$"));

// The size, or 0 if it is not compressed, and then the text.
static byte[] Unpack(byte[] source)
{
    if (BitConverter.ToInt32(source) == 0) return source[4..];
    using var unpacked = new DeflateStream(new MemoryStream(source[4..]), CompressionMode.Decompress);
    var copy = new MemoryStream();
    unpacked.CopyTo(copy);
    return copy.ToArray();
}

void NoPrivatePaths(string name, ZipArchive zip)
{
    foreach (var entry in zip.Entries) NoPrivatePath($"{name}: {entry.FullName}", Read(zip, entry.FullName));
}

void NoPrivatePath(string what, byte[] bytes)
{
    string[] privates = ["/Users/", "/home/", "/root/", "/private/", ":\\Users\\", ":\\a\\", Directory.GetCurrentDirectory(), Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)];
    foreach (var path in privates.Where(p => p.Length > 1))
        Check(bytes.AsSpan().IndexOf(Encoding.UTF8.GetBytes(path)) < 0 && bytes.AsSpan().IndexOf(Encoding.Unicode.GetBytes(path)) < 0,
            $"{what} contains {path}. On your own computer, pack with -p:ContinuousIntegrationBuild=true");
}

static byte[] Read(ZipArchive zip, string file)
{
    using var stream = zip.GetEntry(file)!.Open();
    var copy = new MemoryStream();
    stream.CopyTo(copy);
    return copy.ToArray();
}

// Null if Git refuses, such as for a file that is not there.
static byte[]? Git(params string[] arguments)
{
    using var git = Process.Start(new ProcessStartInfo("git", arguments) { RedirectStandardOutput = true })!;
    var output = new MemoryStream();
    git.StandardOutput.BaseStream.CopyTo(output);
    git.WaitForExit();
    return git.ExitCode == 0 ? output.ToArray() : null;
}

void Same(string what, IEnumerable<string> expected, IEnumerable<string> actual) =>
    Equal(what, string.Join(", ", expected.Order(StringComparer.Ordinal)), string.Join(", ", actual.Order(StringComparer.Ordinal)));

void Equal(string what, string expected, string? actual) => Check(expected == actual, $"{what} should be \"{expected}\", not \"{actual}\"");

void Check(bool condition, string problem)
{
    if (!condition) Fail(problem);
}

void Fail(string problem)
{
    failures++;
    Console.WriteLine($"::error::{problem}");
}

// Writes the types in a method's signature as text.
sealed class TypeNames : ISignatureTypeProvider<string, object?>
{
    public string GetTypeFromDefinition(MetadataReader code, TypeDefinitionHandle handle, byte rawTypeKind)
    {
        var type = code.GetTypeDefinition(handle);
        return type.GetDeclaringType() is { IsNil: false } outer ? $"{GetTypeFromDefinition(code, outer, 0)}.{code.GetString(type.Name)}" : $"{code.GetString(type.Namespace)}.{code.GetString(type.Name)}";
    }

    public string GetTypeFromReference(MetadataReader code, TypeReferenceHandle handle, byte rawTypeKind)
    {
        var type = code.GetTypeReference(handle);
        return type.ResolutionScope.Kind == HandleKind.TypeReference
            ? $"{GetTypeFromReference(code, (TypeReferenceHandle)type.ResolutionScope, 0)}.{code.GetString(type.Name)}" : $"{code.GetString(type.Namespace)}.{code.GetString(type.Name)}";
    }

    public string GetTypeFromSpecification(MetadataReader code, object? context, TypeSpecificationHandle handle, byte rawTypeKind) => code.GetTypeSpecification(handle).DecodeSignature(this, context);
    public string GetGenericInstantiation(string type, ImmutableArray<string> arguments) => $"{type}<{string.Join(", ", arguments)}>";
    public string GetGenericTypeParameter(object? context, int index) => $"!{index}";
    public string GetGenericMethodParameter(object? context, int index) => $"!!{index}";
    public string GetPrimitiveType(PrimitiveTypeCode type) => type.ToString();
    public string GetSZArrayType(string type) => $"{type}[]";
    public string GetArrayType(string type, ArrayShape shape) => $"{type}[{new string(',', shape.Rank - 1)}]";
    public string GetByReferenceType(string type) => $"{type}&";
    public string GetPointerType(string type) => $"{type}*";
    public string GetFunctionPointerType(MethodSignature<string> signature) => $"{signature.ReturnType}*({string.Join(", ", signature.ParameterTypes)})";
    public string GetModifiedType(string modifier, string type, bool isRequired) => type;
    public string GetPinnedType(string type) => type;
}
