using System.Net;
using System.Net.Sockets;
using System.Reflection;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Extensions;

namespace Bijecta.CliAuth.ExtensionsTests;

public sealed class CliAuthHandlerTests
{
    private const string Profile = "api";
    private static readonly Uri Origin = new("https://api.example.test");
    private static readonly Uri OriginWithPort = new("https://api.example.test:443");

    private static AccessToken Token(string value) => new(value, DateTimeOffset.UtcNow.AddHours(1));

    private static AccessToken EnvironmentToken(string value) =>
        (AccessToken)typeof(AccessToken).GetMethod("FromEnvironment", BindingFlags.NonPublic | BindingFlags.Static)!
            .Invoke(null, [value])!;

    private sealed class FakeAuthenticator(Func<AccessToken>? first = null) : ICliAuthenticator
    {
        public int GetCalls { get; private set; }
        public List<(string Profile, AccessToken Rejected)> Renewals { get; } = [];
        public Exception? GetFailure { get; init; }

        public Task<AccessToken> GetAccessTokenAsync(string profile, CancellationToken cancellationToken = default)
        {
            GetCalls++;
            return GetFailure is null ? Task.FromResult((first ?? (() => Token("token-a")))()) : Task.FromException<AccessToken>(GetFailure);
        }

        public Task<AccessToken> RenewAccessTokenAsync(string profile, AccessToken rejected, CancellationToken cancellationToken = default)
        {
            Renewals.Add((profile, rejected));
            return Task.FromResult(Token("token-b"));
        }

        public Task<LoginResult> LoginAsync(string profile, LoginOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<SessionStatus> GetStatusAsync(string profile, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<ProfileSessionStatus>> ListSessionsAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<LogoutResult> LogoutAsync(string profile, LogoutOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class TrackedResponse(HttpStatusCode status) : HttpResponseMessage(status)
    {
        public bool Disposed { get; private set; }

        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            base.Dispose(disposing);
        }
    }

    private sealed class ScriptedHandler(params Func<HttpRequestMessage, TrackedResponse>[] script) : HttpMessageHandler
    {
        public List<string?> SeenAuthorization { get; } = [];
        public List<TrackedResponse> Responses { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            SeenAuthorization.Add(request.Headers.Authorization?.ToString());
            var response = script[Math.Min(SeenAuthorization.Count, script.Length) - 1](request);
            Responses.Add(response);
            return Task.FromResult<HttpResponseMessage>(response);
        }
    }

    private static Func<HttpRequestMessage, TrackedResponse> Respond(HttpStatusCode status, string? challenge = null) => _ =>
    {
        var response = new TrackedResponse(status);
        if (challenge is not null)
        {
            response.Headers.TryAddWithoutValidation("WWW-Authenticate", challenge);
        }

        return response;
    };

    private static HttpClient Client(FakeAuthenticator authenticator, ScriptedHandler inner, params Uri[] origins) =>
        new(new CliAuthHandler(authenticator, Profile, origins.Length == 0 ? [Origin] : origins) { InnerHandler = inner });

    [Fact]
    public async Task AttachesBearerTokenForAllowedOrigin()
    {
        var auth = new FakeAuthenticator();
        var inner = new ScriptedHandler(Respond(HttpStatusCode.OK));
        using var client = Client(auth, inner, OriginWithPort);

        using var response = await client.GetAsync("https://API.example.test/v1/items", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(["Bearer token-a"], inner.SeenAuthorization);
        Assert.Equal(1, auth.GetCalls);
    }

    [Theory]
    [InlineData("https://other.example.test/")]
    [InlineData("http://api.example.test/")]
    [InlineData("https://api.example.test:8443/")]
    public async Task OtherOriginFailsBeforeTokenIsRead(string url)
    {
        var auth = new FakeAuthenticator();
        var inner = new ScriptedHandler(Respond(HttpStatusCode.OK));
        using var client = Client(auth, inner);

        var error = await Assert.ThrowsAsync<CliAuthException>(() => client.GetAsync(url, TestContext.Current.CancellationToken));

        Assert.Equal(AuthErrorCode.DestinationNotAllowed, error.ErrorCode);
        Assert.Equal(0, auth.GetCalls);
        Assert.Empty(inner.SeenAuthorization);
    }

    [Fact]
    public void ConstructorRejectsNoOrigins() => AssertInvalidConfiguration();

    [Theory]
    [InlineData("http://api.example.test")]
    [InlineData("https://a/path")]
    [InlineData("https://a/?q=1")]
    [InlineData("ftp://a")]
    [InlineData("http://10.0.0.1")]
    public void ConstructorRejectsBadOrigins(string origin) => AssertInvalidConfiguration(new Uri(origin));

    [Theory]
    [InlineData("http://127.0.0.1:5099")]
    [InlineData("http://127.0.0.5:5099")]
    [InlineData("http://localhost:5099")]
    [InlineData("http://[::1]:5099")]
    [InlineData("https://api.example.test")]
    public void ConstructorAcceptsLoopbackAndHttpsOrigins(string origin) =>
        _ = new CliAuthHandler(new FakeAuthenticator(), Profile, [new Uri(origin)]);

    private static void AssertInvalidConfiguration(params Uri[] origins)
    {
        var error = Assert.Throws<CliAuthException>(() => new CliAuthHandler(new FakeAuthenticator(), Profile, origins));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
    }

    [Fact]
    public async Task ExistingAuthorizationHeaderFails()
    {
        var auth = new FakeAuthenticator();
        var inner = new ScriptedHandler(Respond(HttpStatusCode.OK));
        using var client = Client(auth, inner);
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example.test/");
        request.Headers.TryAddWithoutValidation("Authorization", "Basic abc");

        var error = await Assert.ThrowsAsync<CliAuthException>(() => client.SendAsync(request, TestContext.Current.CancellationToken));

        Assert.Equal(AuthErrorCode.InvalidRequest, error.ErrorCode);
        Assert.Equal(0, auth.GetCalls);
        Assert.Empty(inner.SeenAuthorization);
    }

    [Fact]
    public async Task StepUpChallengeThrows()
    {
        var auth = new FakeAuthenticator();
        var inner = new ScriptedHandler(Respond(HttpStatusCode.Unauthorized,
            "Bearer error=\"insufficient_user_authentication\", acr_values=\"urn:mfa\", max_age=\"60\""));
        using var client = Client(auth, inner);

        var error = await Assert.ThrowsAsync<StepUpRequiredException>(() => client.GetAsync("https://api.example.test/", TestContext.Current.CancellationToken));

        Assert.Equal(Profile, error.Profile);
        Assert.Equal(["urn:mfa"], error.Challenge.AcrValues);
        Assert.True(inner.Responses[0].Disposed);
        Assert.Empty(auth.Renewals);
    }

    [Fact]
    public async Task InvalidTokenOnGetRenewsOnceAndResends()
    {
        var auth = new FakeAuthenticator();
        var inner = new ScriptedHandler(
            Respond(HttpStatusCode.Unauthorized, "Bearer error=\"invalid_token\""),
            Respond(HttpStatusCode.OK));
        using var client = Client(auth, inner);
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example.test/v1?x=1");
        request.Headers.TryAddWithoutValidation("X-Custom", "yes");

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(["Bearer token-a", "Bearer token-b"], inner.SeenAuthorization);
        var renewal = Assert.Single(auth.Renewals);
        Assert.Equal(Profile, renewal.Profile);
        Assert.Equal("token-a", renewal.Rejected.Value);
        Assert.True(inner.Responses[0].Disposed);
        Assert.Equal(1, auth.GetCalls);
    }

    [Fact]
    public async Task BareBearerChallengeRenews()
    {
        var auth = new FakeAuthenticator();
        var inner = new ScriptedHandler(Respond(HttpStatusCode.Unauthorized, "Bearer realm=\"api\""), Respond(HttpStatusCode.OK));
        using var client = Client(auth, inner);

        using var response = await client.GetAsync("https://api.example.test/", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Single(auth.Renewals);
    }

    [Fact]
    public async Task SecondUnauthorizedIsReturned()
    {
        var auth = new FakeAuthenticator();
        var inner = new ScriptedHandler(
            Respond(HttpStatusCode.Unauthorized, "Bearer error=\"invalid_token\""),
            Respond(HttpStatusCode.Unauthorized, "Bearer error=\"invalid_token\""));
        using var client = Client(auth, inner);

        using var response = await client.GetAsync("https://api.example.test/", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Single(auth.Renewals);
        Assert.Equal(2, inner.SeenAuthorization.Count);
    }

    [Fact]
    public async Task PostWithBodyIsNeverResent()
    {
        var auth = new FakeAuthenticator();
        var inner = new ScriptedHandler(Respond(HttpStatusCode.Unauthorized, "Bearer error=\"invalid_token\""), Respond(HttpStatusCode.OK));
        using var client = Client(auth, inner);

        using var response = await client.PostAsync("https://api.example.test/", new StringContent("{}"), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Single(inner.SeenAuthorization);
        Assert.Empty(auth.Renewals);
    }

    [Fact]
    public async Task EnvironmentTokenUnauthorizedIsReturned()
    {
        var auth = new FakeAuthenticator(() => EnvironmentToken("env-token"));
        var inner = new ScriptedHandler(Respond(HttpStatusCode.Unauthorized, "Bearer error=\"invalid_token\""), Respond(HttpStatusCode.OK));
        using var client = Client(auth, inner);

        using var response = await client.GetAsync("https://api.example.test/", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(["Bearer env-token"], inner.SeenAuthorization);
        Assert.Empty(auth.Renewals);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, null)]
    [InlineData(HttpStatusCode.InternalServerError, null)]
    [InlineData(HttpStatusCode.Unauthorized, "Bearer error=\"insufficient_scope\", scope=\"a\"")]
    [InlineData(HttpStatusCode.Unauthorized, "Bearer error=\"insufficient_user_authentication\"")]
    [InlineData(HttpStatusCode.Unauthorized, "Basic realm=\"x\"")]
    [InlineData(HttpStatusCode.Unauthorized, "Bearer error=\"invalid_token")]
    public async Task OtherStatusesPassThrough(HttpStatusCode status, string? challenge)
    {
        var auth = new FakeAuthenticator();
        var inner = new ScriptedHandler(Respond(status, challenge), Respond(HttpStatusCode.OK));
        using var client = Client(auth, inner);

        using var response = await client.GetAsync("https://api.example.test/", TestContext.Current.CancellationToken);

        Assert.Equal(status, response.StatusCode);
        Assert.Single(inner.SeenAuthorization);
        Assert.Empty(auth.Renewals);
    }

    [Fact]
    public async Task CoreExceptionsPropagate()
    {
        var auth = new FakeAuthenticator { GetFailure = new CliAuthException(AuthErrorCode.ReauthenticationRequired) };
        var inner = new ScriptedHandler(Respond(HttpStatusCode.OK));
        using var client = Client(auth, inner);

        var error = await Assert.ThrowsAsync<CliAuthException>(() => client.GetAsync("https://api.example.test/", TestContext.Current.CancellationToken));

        Assert.Equal(AuthErrorCode.ReauthenticationRequired, error.ErrorCode);
        Assert.Empty(inner.SeenAuthorization);
    }

    [Fact]
    public async Task RedirectToOtherOriginDropsAuthorization()
    {
        var ct = TestContext.Current.CancellationToken;
        var (allowed, allowedPort) = Listen();
        var (other, otherPort) = Listen();
        using var _ = allowed;
        using var __ = other;
        string? allowedSaw = null;
        string? otherSaw = "unset";
        var serveAllowed = Task.Run(async () =>
        {
            var context = await allowed.GetContextAsync();
            allowedSaw = context.Request.Headers["Authorization"];
            context.Response.StatusCode = 302;
            context.Response.RedirectLocation = $"http://127.0.0.1:{otherPort}/landing";
            context.Response.Close();
        }, ct);
        var serveOther = Task.Run(async () =>
        {
            var context = await other.GetContextAsync();
            otherSaw = context.Request.Headers["Authorization"];
            context.Response.StatusCode = 200;
            context.Response.Close();
        }, ct);

        var inner = new SocketsHttpHandler { AllowAutoRedirect = true };
        using var client = new HttpClient(new CliAuthHandler(new FakeAuthenticator(), Profile, [new Uri($"http://127.0.0.1:{allowedPort}")])
        {
            InnerHandler = inner,
        });

        using var response = await client.GetAsync($"http://127.0.0.1:{allowedPort}/start", ct);
        await Task.WhenAll(serveAllowed, serveOther);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Bearer token-a", allowedSaw);
        Assert.Null(otherSaw);
    }

    private static (HttpListener Listener, int Port) Listen()
    {
        for (var attempt = 0; attempt < 20; attempt++)
        {
            var probe = new TcpListener(IPAddress.Loopback, 0);
            probe.Start();
            var port = ((IPEndPoint)probe.LocalEndpoint).Port;
            probe.Stop();
            var listener = new HttpListener();
            listener.Prefixes.Add($"http://127.0.0.1:{port}/");
            try
            {
                listener.Start();
                return (listener, port);
            }
            catch (HttpListenerException)
            {
                listener.Close();
            }
        }

        throw new InvalidOperationException("No free loopback port.");
    }
}
