using System.Text.Json;
using System.Text.Json.Serialization;
using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.Example.Cli;

// One credential-free JSON line; absent values are omitted. Source-generated, so the CLI stays Native AOT compatible.
internal sealed record ExampleOutput(
    string? Action = null,
    string? Profile = null,
    string? Subject = null,
    DateTimeOffset? ExpiresAtUtc = null,
    IReadOnlyList<string>? GrantedScopes = null,
    SessionStatusKind? Kind = null,
    bool? LocalSessionRemoved = null,
    RevocationOutcome? RevocationOutcome = null,
    AccessTokenSource? Source = null,
    int? HttpStatus = null,
    string? Acr = null,
    IReadOnlyList<string>? Amr = null,
    DateTimeOffset? AuthenticatedAtUtc = null,
    AuthErrorCode? Error = null,
    string? Message = null,
    Guid? CorrelationId = null)
{
    internal static void Print(ExampleOutput output, TextWriter? writer = null) =>
        (writer ?? Console.Out).WriteLine(JsonSerializer.Serialize(output, ExampleJsonContext.Default.ExampleOutput));
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull, UseStringEnumConverter = true)]
[JsonSerializable(typeof(ExampleOutput))]
internal sealed partial class ExampleJsonContext : JsonSerializerContext;
