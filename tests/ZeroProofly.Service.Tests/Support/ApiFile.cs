using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using YamlDotNet.Serialization;

namespace ZeroProofly.Service.Tests.Support;

/// <summary>Reads <c>service/openapi.yaml</c>, and checks values against the schemas in it.</summary>
internal static class ApiFile
{
    public static readonly string Path = System.IO.Path.Combine(Repo.Root, "service", "openapi.yaml");

    /// <summary>The file as JSON, which is what OpenAPI is under its YAML.</summary>
    public static JsonObject Read() =>
        (JsonObject)ToJson(new DeserializerBuilder().WithAttemptingUnquotedStringTypeDeserialization().Build().Deserialize<object>(File.ReadAllText(Path)))!;

    private static JsonNode? ToJson(object? yaml) => yaml switch
    {
        null => null,
        IDictionary<object, object> map => new JsonObject(map.Select(entry => KeyValuePair.Create(Convert.ToString(entry.Key, CultureInfo.InvariantCulture)!, ToJson(entry.Value)))),
        IEnumerable<object> list => new JsonArray([.. list.Select(ToJson)]),
        string text => JsonValue.Create(text),
        bool flag => JsonValue.Create(flag),
        IConvertible number => JsonValue.Create(Convert.ToDecimal(number, CultureInfo.InvariantCulture)),
        _ => throw new InvalidOperationException($"The file has a {yaml.GetType().Name}, which this test cannot read."),
    };

    /// <summary>What a <c>$ref</c> names, with the names beside the <c>$ref</c> added. Anything else as it is.</summary>
    public static JsonObject Resolve(JsonObject file, JsonNode part)
    {
        var given = part.AsObject();
        if (given["$ref"] is not { } reference) return given;
        var pointer = reference.GetValue<string>();
        Assert.StartsWith("#/", pointer);
        JsonNode? found = file;
        foreach (var name in pointer[2..].Split('/')) found = found?[name];
        Assert.True(found is JsonObject, $"{pointer} leads nowhere.");
        var whole = Resolve(file, found!).DeepClone().AsObject();
        foreach (var (name, value) in given) if (name != "$ref") whole[name] = value?.DeepClone();
        return whole;
    }

    /// <summary>Every <c>$ref</c> anywhere under a part of the file.</summary>
    public static IEnumerable<JsonObject> References(JsonNode? part) => part switch
    {
        JsonObject map => (map.ContainsKey("$ref") ? [map] : Enumerable.Empty<JsonObject>()).Concat(map.SelectMany(entry => References(entry.Value))),
        JsonArray list => list.SelectMany(References),
        _ => [],
    };

    /// <summary>
    /// Fails unless the value is as the schema says. It knows only the words below, and fails on any other, so that the file cannot say what no test
    /// checks.
    /// </summary>
    /// <param name="exact">For a real reply: a name that the schema does not have fails too.</param>
    public static void Check(JsonObject file, JsonNode schema, JsonNode? value, string where, bool exact)
    {
        foreach (var (word, rule) in Resolve(file, schema))
        {
            switch (word)
            {
                case "description" or "title":
                    break;
                case "type":
                    var types = rule is JsonArray several ? several.Select(t => t!.GetValue<string>()) : [rule!.GetValue<string>()];
                    Assert.True(types.Contains(TypeOf(value)), $"{where} is {TypeOf(value)}, not {rule!.ToJsonString()}.");
                    break;
                case "enum":
                    Assert.True(rule!.AsArray().Any(allowed => JsonNode.DeepEquals(allowed, value)), $"{where} is {value?.ToJsonString() ?? "null"}, which is not one of {rule.ToJsonString()}.");
                    break;
                case "const":
                    Assert.True(JsonNode.DeepEquals(rule, value), $"{where} is {value?.ToJsonString() ?? "null"}, not {rule?.ToJsonString()}.");
                    break;
                case "required":
                    foreach (var name in rule!.AsArray()) Assert.True(value is JsonObject map && map.ContainsKey(name!.GetValue<string>()), $"{where} has no {name}.");
                    break;
                case "properties":
                    if (value is not JsonObject members) break;
                    foreach (var (name, member) in members)
                    {
                        if (rule![name] is { } inner) Check(file, inner, member, $"{where}.{name}", exact);
                        else Assert.False(exact, $"{where} has {name}, which the file does not.");
                    }
                    break;
                case "items":
                    if (value is not JsonArray items) break;
                    for (var i = 0; i < items.Count; i++) Check(file, rule!, items[i], $"{where}[{i}]", exact);
                    break;
                default:
                    Assert.Fail($"The file uses \"{word}\" at {where}, which this test does not know. Teach it, so that it is checked.");
                    break;
            }
        }
    }

    private static string TypeOf(JsonNode? value) => value?.GetValueKind() switch
    {
        null or JsonValueKind.Null => "null",
        JsonValueKind.Object => "object",
        JsonValueKind.Array => "array",
        JsonValueKind.String => "string",
        JsonValueKind.True or JsonValueKind.False => "boolean",
        _ => "number",
    };
}
