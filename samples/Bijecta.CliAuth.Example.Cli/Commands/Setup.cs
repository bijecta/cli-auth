using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Extensions;
using Bijecta.CliAuth.Storage.Linux;
using Bijecta.CliAuth.Storage.MacOS;
using Bijecta.CliAuth.Storage.Windows;
using Microsoft.Extensions.DependencyInjection;

namespace Bijecta.CliAuth.Example.Cli.Commands;

internal static class Setup
{
    internal const string ProfileName = "example";
    internal const string ApiClient = "api";
    internal const string TokenVariable = "BIJECTA_EXAMPLE_TOKEN";

    // The Extensions package in action: one AddCliAuth call registers the authenticator, and AddCliAuthHandler makes
    // the "api" HttpClient attach the access token, renew it once on a 401, and report a step-up as an exception.
    internal static ServiceProvider Build(Uri issuer, Uri api, string storageDirectory)
    {
        var services = new ServiceCollection();
        services.AddCliAuth(auth => auth
            .AddProfile(new OidcProfile("bijecta-example", ProfileName, issuer, "bijecta-example-cli",
                persistence: PersistenceMode.Protected,
                // The example issuer is plain HTTP on the loopback address; real issuers must use HTTPS.
                allowLoopbackHttp: true,
                accessTokenEnvironmentVariable: TokenVariable))
            .UseTokenStore(ProtectedStore(storageDirectory)));
        services.AddHttpClient(ApiClient, client => client.BaseAddress = api)
            .AddCliAuthHandler(ProfileName, api);
        return services.BuildServiceProvider();
    }

    static ITokenStore ProtectedStore(string directory)
    {
        if (OperatingSystem.IsWindows()) { return new DpapiTokenStore(directory); }
        if (OperatingSystem.IsMacOS()) { return new KeychainTokenStore(directory); }
        if (OperatingSystem.IsLinux()) { return new SecretServiceTokenStore(directory); }
        throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
    }
}
