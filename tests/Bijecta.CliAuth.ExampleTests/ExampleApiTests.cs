using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text.Json;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Example.Api;
using Microsoft.AspNetCore.Builder;

namespace Bijecta.CliAuth.ExampleTests;

public sealed class ExampleApiTests : IAsyncLifetime
{
    private const string Mfa = "urn:example:mfa";
    private WebApplication _app = null!;
    private string _origin = null!;
    private readonly HttpClient _http = new();

    public async ValueTask InitializeAsync()
    {
        // A free loopback port per run; 5099 is only the default for `dotnet run`.
        using var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        _origin = $"http://127.0.0.1:{port}";
        _app = ExampleApi.Create(["--urls", _origin, "--Logging:LogLevel:Default=Warning"]);
        await _app.StartAsync();
    }

    public async ValueTask DisposeAsync()
    {
        _http.Dispose();
        await _app.DisposeAsync();
    }

    private CliAuthenticator Authenticator() => new(
        new CliAuthSettings
        {
            HostId = "example-tests",
            Profiles =
            {
                ["work"] = new() { Issuer = _origin + "/issuer", ClientId = "bijecta-example-cli", AllowLoopbackHttp = true }
            }
        },
        new MemoryTokenStore(), PersistenceMode.MemoryOnly);

    private static LoginOptions Device(params string[] acr) =>
        new(LoginFlow.Device, (_, _) => Task.CompletedTask, acrValues: acr.Length == 0 ? null : acr);

    private Task<HttpResponseMessage> GetAsync(string path, AccessToken token) =>
        _http.SendAsync(new HttpRequestMessage(HttpMethod.Get, _origin + path)
        {
            Headers = { Authorization = new AuthenticationHeaderValue("Bearer", token.Value) }
        }, TestContext.Current.CancellationToken);

    private async Task<HttpResponseMessage> PostAsync(string path, CancellationToken ct, params (string, string)[] fields) =>
        await _http.PostAsync(_origin + "/issuer/" + path,
            new FormUrlEncodedContent(fields.ToDictionary(f => f.Item1, f => f.Item2)), ct);

    private static async Task<JsonElement> ReadAsync(HttpResponseMessage reply, CancellationToken ct) =>
        JsonDocument.Parse(await reply.Content.ReadAsStringAsync(ct)).RootElement.Clone();

    // A device login against the test issuer, without the library.
    private async Task<string> DeviceRefreshTokenAsync(CancellationToken ct)
    {
        var device = await ReadAsync(await PostAsync("device", ct, ("client_id", "bijecta-example-cli")), ct);
        var grant = ("grant_type", "urn:ietf:params:oauth:grant-type:device_code");
        var code = ("device_code", device.GetProperty("device_code").GetString()!);
        using var pending = await PostAsync("token", ct, grant, code);
        Assert.Equal("authorization_pending", (await ReadAsync(pending, ct)).GetProperty("error").GetString());
        var tokens = await ReadAsync(await PostAsync("token", ct, grant, code), ct);
        return tokens.GetProperty("refresh_token").GetString()!;
    }

    [Fact(Timeout = 30_000)]
    public async Task DiscoveryDescribesTheDeviceFlow()
    {
        using var reply = await _http.GetAsync(_origin + "/issuer/.well-known/openid-configuration", TestContext.Current.CancellationToken);
        using var json = JsonDocument.Parse(await reply.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        var root = json.RootElement;
        Assert.Equal(_origin + "/issuer", root.GetProperty("issuer").GetString());
        Assert.Equal(_origin + "/issuer/device", root.GetProperty("device_authorization_endpoint").GetString());
        Assert.Equal(_origin + "/issuer/token", root.GetProperty("token_endpoint").GetString());
        Assert.Equal(_origin + "/issuer/keys", root.GetProperty("jwks_uri").GetString());
        Assert.Equal(_origin + "/issuer/revoke", root.GetProperty("revocation_endpoint").GetString());
        Assert.Contains("refresh_token", root.GetProperty("grant_types_supported").EnumerateArray().Select(e => e.GetString()));
    }

    [Fact(Timeout = 30_000)]
    public async Task DeviceLoginProducesATokenThatTheApiAccepts()
    {
        var auth = Authenticator();
        var login = await auth.LoginAsync("work", Device(), TestContext.Current.CancellationToken);
        Assert.Equal("example-user", login.Subject);
        Assert.Equal("urn:example:basic", login.AuthenticationContext);

        using var reply = await GetAsync("/me", await auth.GetAccessTokenAsync("work", TestContext.Current.CancellationToken));
        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        using var json = JsonDocument.Parse(await reply.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal("example-user", json.RootElement.GetProperty("subject").GetString());
    }

    [Fact(Timeout = 30_000)]
    public async Task ApiRejectsRequestsWithoutAToken()
    {
        using var reply = await _http.GetAsync(_origin + "/me", TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Unauthorized, reply.StatusCode);
    }

    [Fact(Timeout = 30_000)]
    public async Task AdminChallengesABasicLoginForMultiFactor()
    {
        var auth = Authenticator();
        await auth.LoginAsync("work", Device(), TestContext.Current.CancellationToken);
        using var reply = await GetAsync("/admin", await auth.GetAccessTokenAsync("work", TestContext.Current.CancellationToken));
        Assert.Equal(HttpStatusCode.Unauthorized, reply.StatusCode);
        Assert.Equal($"Bearer error=\"insufficient_user_authentication\", acr_values=\"{Mfa}\"",
            Assert.Single(reply.Headers.WwwAuthenticate.Select(h => h.ToString())));
    }

    [Fact(Timeout = 30_000)]
    public async Task AdminAcceptsAMultiFactorLoginAndKeepsItAcrossRefresh()
    {
        var auth = Authenticator();
        var login = await auth.LoginAsync("work", Device(Mfa), TestContext.Current.CancellationToken);
        Assert.Equal(Mfa, login.AuthenticationContext);
        var first = await auth.GetAccessTokenAsync("work", TestContext.Current.CancellationToken);
        using (var reply = await GetAsync("/admin", first))
        {
            Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        }

        var renewed = await auth.RenewAccessTokenAsync("work", first, TestContext.Current.CancellationToken);
        Assert.NotEqual(first.Value, renewed.Value);
        using var again = await GetAsync("/admin", renewed);
        Assert.Equal(HttpStatusCode.OK, again.StatusCode);

        // The rotated refresh token also works, so rotation does not break the next renewal.
        var third = await auth.RenewAccessTokenAsync("work", renewed, TestContext.Current.CancellationToken);
        using var last = await GetAsync("/admin", third);
        Assert.Equal(HttpStatusCode.OK, last.StatusCode);
    }

    [Fact(Timeout = 30_000)]
    public async Task ARotatedAwayRefreshTokenIsRejected()
    {
        var ct = TestContext.Current.CancellationToken;
        var old = ("refresh_token", await DeviceRefreshTokenAsync(ct));
        using var first = await PostAsync("token", ct, ("grant_type", "refresh_token"), old);
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        using var reused = await PostAsync("token", ct, ("grant_type", "refresh_token"), old);
        Assert.Equal(HttpStatusCode.BadRequest, reused.StatusCode);
        Assert.Equal("invalid_grant", (await ReadAsync(reused, ct)).GetProperty("error").GetString());
    }

    [Fact(Timeout = 30_000)]
    public async Task ARevokedRefreshTokenIsRejected()
    {
        var ct = TestContext.Current.CancellationToken;
        var token = await DeviceRefreshTokenAsync(ct);
        using var revoked = await PostAsync("revoke", ct, ("token", token));
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        using var refresh = await PostAsync("token", ct, ("grant_type", "refresh_token"), ("refresh_token", token));
        Assert.Equal(HttpStatusCode.BadRequest, refresh.StatusCode);
        Assert.Equal("invalid_grant", (await ReadAsync(refresh, ct)).GetProperty("error").GetString());
        // Revoking a token that is already invalid succeeds (RFC 7009).
        using var again = await PostAsync("revoke", ct, ("token", token));
        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
    }
}
