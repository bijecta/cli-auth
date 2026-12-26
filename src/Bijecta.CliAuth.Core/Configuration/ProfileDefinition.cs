namespace Bijecta.CliAuth.Core;

// Turns the Host's settings into validated Profiles. The first problem wins and is reported by its path.
internal static class ProfileDefinition
{
    internal static IReadOnlyList<OidcProfile> Validate(CliAuthSettings? settings, PersistenceMode requiredPersistence)
    {
        RequireDefined(requiredPersistence);
        var hostId = HostId(settings?.HostId);
        if (settings!.Profiles.Count == 0)
        {
            throw CliAuthException.InvalidOption("Profiles", ConfigurationProblem.NoProfiles);
        }

        var profiles = new List<OidcProfile>(settings.Profiles.Count);
        var names = new HashSet<string>(StringComparer.Ordinal);
        var position = 0;
        foreach (var (name, options) in settings.Profiles)
        {
            var path = ProfilePath(name, ++position);
            Option(path, ConfigurationProblem.Identifier, () => ContractValidation.Identifier(name));
            if (!names.Add(ContractValidation.CanonicalProfileName(name)))
            {
                throw CliAuthException.InvalidOption(path, ConfigurationProblem.DuplicateProfile);
            }

            profiles.Add(Profile(hostId, name, path, options, requiredPersistence));
        }

        return profiles;
    }

    internal static OidcProfile Validate(string hostId, string name, CliAuthProfileSettings settings,
        PersistenceMode requiredPersistence)
    {
        RequireDefined(requiredPersistence);
        HostId(hostId);
        var path = ProfilePath(name, 1);
        Option(path, ConfigurationProblem.Identifier, () => ContractValidation.Identifier(name));
        return Profile(hostId, name, path, settings, requiredPersistence);
    }

    private static void RequireDefined(PersistenceMode requiredPersistence)
    {
        if (!Enum.IsDefined(requiredPersistence))
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }
    }

    private static string HostId(string? hostId) => Option("HostId", ConfigurationProblem.Identifier,
        () => ContractValidation.Identifier(Required("HostId", hostId)));

    private static string ProfilePath(string name, int position) =>
        $"Profiles:{ConfigurationProblem.Segment(name, position)}";

    // Options are checked in a fixed order. A missing Profile is a Profile without its first required option.
    private static OidcProfile Profile(string hostId, string name, string path, CliAuthProfileSettings? settings,
        PersistenceMode persistence)
    {
        var issuerPath = $"{path}:Issuer";
        var issuerText = Required(issuerPath, settings?.Issuer);
        var options = settings!;
        var loopback = options.AllowLoopbackHttp;
        var issuer = Option(issuerPath,
            loopback ? ConfigurationProblem.IssuerOrLoopback : ConfigurationProblem.Issuer,
            () => ContractValidation.Issuer(Absolute(issuerText), loopback));
        var clientIdPath = $"{path}:ClientId";
        var clientIdText = Required(clientIdPath, options.ClientId);
        var clientId = Option(clientIdPath, ConfigurationProblem.Identifier,
            () => ContractValidation.Identifier(clientIdText));
        var scopes = Option($"{path}:Scopes", ConfigurationProblem.Scopes,
            () => ContractValidation.Scopes(options.Scopes, includeOpenId: true));
        var port = Option($"{path}:CallbackPort", ConfigurationProblem.CallbackPort,
            () => ContractValidation.CallbackPort(options.CallbackPort ?? 0));
        var callbackPath = Option($"{path}:CallbackPath", ConfigurationProblem.CallbackPath,
            () => ContractValidation.CallbackPath(options.CallbackPath ?? "/callback/"));
        var origins = Option($"{path}:AllowedEndpointOrigins",
            loopback ? ConfigurationProblem.OriginsOrLoopback : ConfigurationProblem.Origins,
            () => Origins(options.AllowedEndpointOrigins, loopback));
        var margin = Option($"{path}:ExpiryMarginSeconds", ConfigurationProblem.ExpiryMargin,
            () => ContractValidation.ExpiryMargin(Seconds(options.ExpiryMarginSeconds)));
        var refreshAhead = Option($"{path}:RefreshAheadSeconds", ConfigurationProblem.RefreshAhead,
            () => ContractValidation.RefreshAhead(Seconds(options.RefreshAheadSeconds), margin));
        var maxAge = Option($"{path}:MaxAgeSeconds", ConfigurationProblem.MaxAge,
            () => ContractValidation.MaxAge(Seconds(options.MaxAgeSeconds)));
        var variable = Option($"{path}:AccessTokenEnvironmentVariable", ConfigurationProblem.EnvironmentVariable,
            () => ContractValidation.EnvironmentVariableName(options.AccessTokenEnvironmentVariable));
        var acrValues = Option($"{path}:AcrValues", ConfigurationProblem.AcrValues,
            () => ContractValidation.AcrValues(options.AcrValues));
        var claims = Option($"{path}:ClaimsRequest", ConfigurationProblem.ClaimsRequest,
            () => ContractValidation.ClaimsRequest(options.ClaimsRequest));
        var parameters = Option($"{path}:AdditionalAuthorizationParameters", ConfigurationProblem.Parameters,
            () => ContractValidation.AuthorizationParameters(options.AdditionalAuthorizationParameters));

        return new OidcProfile
        {
            HostId = hostId,
            ProfileName = name,
            Issuer = issuer,
            ClientId = clientId,
            Scopes = scopes,
            Persistence = persistence,
            Callback = new BrowserCallbackOptions { Port = port, Path = callbackPath },
            AllowLoopbackHttp = loopback,
            AllowedEndpointOrigins = origins,
            ExpiryMargin = margin,
            RefreshAhead = refreshAhead,
            AccessTokenEnvironmentVariable = variable,
            AcrValues = acrValues,
            MaxAge = maxAge,
            ClaimsRequest = claims,
            AdditionalAuthorizationParameters = parameters
        };
    }

    // Each origin is checked, then kept once in its canonical form, sorted, so order and spelling do not matter.
    private static IReadOnlyList<Uri> Origins(IReadOnlyList<string>? origins, bool allowLoopbackHttp)
    {
        var result = new SortedDictionary<string, Uri>(StringComparer.Ordinal);
        foreach (var text in origins ?? [])
        {
            var canonical = ContractValidation.Origin(Absolute(text), allowLoopbackHttp).GetLeftPart(UriPartial.Authority);
            result[canonical] = new Uri(canonical);
        }

        return Array.AsReadOnly(result.Values.ToArray());
    }

    private static string Required(string path, string? value) =>
        value ?? throw CliAuthException.InvalidOption(path, ConfigurationProblem.Required);

    // Text that is not an absolute URL fails the same rule as a wrong URL.
    private static Uri? Absolute(string? text) => Uri.TryCreate(text, UriKind.Absolute, out var uri) ? uri : null;

    private static TimeSpan? Seconds(int? seconds) => seconds is { } value ? TimeSpan.FromSeconds(value) : null;

    // The shared rules know no paths; this names the option they rejected.
    private static T Option<T>(string path, string problem, Func<T> validate)
    {
        try
        {
            return validate();
        }
        catch (CliAuthException error) when (error.ConfigurationPath is null)
        {
            throw CliAuthException.InvalidOption(path, problem);
        }
    }
}
