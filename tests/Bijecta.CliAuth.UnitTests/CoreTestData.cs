using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.UnitTests;

internal static class CoreTestData
{
    internal static readonly DateTimeOffset Now = new(2026, 10, 27, 12, 0, 0, TimeSpan.Zero);

    internal static OidcProfile Profile(string application = "sample.cli", string name = "work",
        string issuer = "https://issuer.example.test", string client = "sample-client",
        IEnumerable<string>? scopes = null, int? callbackPort = null, string? callbackPath = null,
        bool allowLoopbackHttp = false, TimeSpan? margin = null,
        PersistenceMode persistence = PersistenceMode.MemoryOnly, TimeSpan? refreshAhead = null,
        string? tokenVariable = null, IEnumerable<string>? acrValues = null, TimeSpan? maxAge = null,
        string? claims = null, IEnumerable<KeyValuePair<string, string>>? parameters = null,
        IEnumerable<Uri>? origins = null)
    {
        var settings = new CliAuthProfileSettings
        {
            Issuer = issuer,
            ClientId = client,
            Scopes = scopes?.ToArray(),
            CallbackPort = callbackPort,
            CallbackPath = callbackPath,
            AllowLoopbackHttp = allowLoopbackHttp,
            AllowedEndpointOrigins = origins?.Select(origin => origin.OriginalString).ToArray(),
            ExpiryMarginSeconds = WholeSeconds(margin),
            RefreshAheadSeconds = WholeSeconds(refreshAhead),
            AccessTokenEnvironmentVariable = tokenVariable,
            AcrValues = acrValues?.ToArray(),
            MaxAgeSeconds = WholeSeconds(maxAge),
            ClaimsRequest = claims
        };
        foreach (var (key, value) in parameters ?? [])
        {
            settings.AdditionalAuthorizationParameters.Add(key, value);
        }

        return ProfileDefinition.Validate(application, name, settings, persistence);
    }

    // The settings hold whole seconds; a fraction must not be truncated silently.
    private static int? WholeSeconds(TimeSpan? value) => value is not { } time ? null
        : time.Ticks % TimeSpan.TicksPerSecond == 0 ? checked((int)(time.Ticks / TimeSpan.TicksPerSecond))
        : throw new ArgumentException("Only whole seconds can be expressed.", nameof(value));

    internal static StoredSession Session(DateTimeOffset? expiry = null, string? refresh = "synthetic-refresh",
        SessionLifecycleState state = SessionLifecycleState.Active, long generation = 0) =>
        new(generation, Guid.NewGuid(), state,
            new AccessToken("synthetic-access", expiry ?? Now.AddMinutes(5), ["api.read"]), refresh,
            new Uri("https://issuer.example.test"), "sample-client", "synthetic-subject");

    internal sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        internal DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
