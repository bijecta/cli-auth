using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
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
        public List<(string? Profile, AccessToken Rejected)> Renewals { get; } = [];
        public Exception? GetFailure { get; init; }
        public Exception? RenewFailure { get; init; }

        public Task<AccessToken> GetAccessTokenAsync(string? profile, CancellationToken cancellationToken = default)
        {
            GetCalls++;
            return GetFailure is null ? Task.FromResult((first ?? (() => Token("token-a")))()) : Task.FromException<AccessToken>(GetFailure);
        }

        public Task<AccessToken> RenewAccessTokenAsync(string? profile, AccessToken rejected, CancellationToken cancellationToken = default)
        {
            Renewals.Add((profile, rejected));
            return RenewFailure is null ? Task.FromResult(Token("token-b")) : Task.FromException<AccessToken>(RenewFailure);
        }

        public Task<LoginResult> LoginAsync(string? profile, LoginOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<SessionStatus> GetStatusAsync(string? profile, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<ProfileSessionStatus>> ListSessionsAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<LogoutResult> LogoutAsync(string? profile, LogoutOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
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
        public List<(Uri? Uri, string? Custom)> Seen { get; } = [];
        public List<TrackedResponse> Responses { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            SeenAuthorization.Add(request.Headers.Authorization?.ToString());
            Seen.Add((request.RequestUri, request.Headers.TryGetValues("X-Custom", out var values) ? string.Join(",", values) : null));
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
    public async Task StepUpChallengeWithoutRequirementsThrowsEmptyChallenge()
    {
        var auth = new FakeAuthenticator();
        var inner = new ScriptedHandler(Respond(HttpStatusCode.Unauthorized, "Bearer error=\"insufficient_user_authentication\""));
        using var client = Client(auth, inner);

        var error = await Assert.ThrowsAsync<StepUpRequiredException>(() => client.GetAsync("https://api.example.test/", TestContext.Current.CancellationToken));

        Assert.Empty(error.Challenge.AcrValues);
        Assert.Empty(auth.Renewals);
    }

    [Fact]
    public async Task StepUpChallengeOnResendThrows()
    {
        var auth = new FakeAuthenticator();
        var inner = new ScriptedHandler(
            Respond(HttpStatusCode.Unauthorized, "Bearer error=\"invalid_token\""),
            Respond(HttpStatusCode.Unauthorized, "Bearer error=\"insufficient_user_authentication\", acr_values=\"urn:mfa\""));
        using var client = Client(auth, inner);

        var error = await Assert.ThrowsAsync<StepUpRequiredException>(() => client.GetAsync("https://api.example.test/", TestContext.Current.CancellationToken));

        Assert.Equal(["urn:mfa"], error.Challenge.AcrValues);
        Assert.Single(auth.Renewals);
        Assert.Equal(2, inner.SeenAuthorization.Count);
        Assert.True(inner.Responses[1].Disposed);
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
        Assert.Null(response.RequestMessage?.Headers.Authorization);
        Assert.All(inner.Seen, seen =>
        {
            Assert.Equal(new Uri("https://api.example.test/v1?x=1"), seen.Uri);
            Assert.Equal("yes", seen.Custom);
        });
    }

    [Fact]
    public async Task RenewalFailurePropagatesAndDisposesResponse()
    {
        var auth = new FakeAuthenticator { RenewFailure = new CliAuthException(AuthErrorCode.ReauthenticationRequired) };
        var inner = new ScriptedHandler(Respond(HttpStatusCode.Unauthorized, "Bearer error=\"invalid_token\""), Respond(HttpStatusCode.OK));
        using var client = Client(auth, inner);

        var error = await Assert.ThrowsAsync<CliAuthException>(() => client.GetAsync("https://api.example.test/", TestContext.Current.CancellationToken));

        Assert.Equal(AuthErrorCode.ReauthenticationRequired, error.ErrorCode);
        Assert.True(inner.Responses[0].Disposed);
        Assert.Single(inner.SeenAuthorization);
    }

    [Fact]
    public async Task CallersRequestIsLeftWithoutAuthorizationAndCanBeResent()
    {
        var auth = new FakeAuthenticator();
        var inner = new ScriptedHandler(Respond(HttpStatusCode.OK), Respond(HttpStatusCode.OK));
        var handler = new CliAuthHandler(auth, Profile, [Origin]) { InnerHandler = inner };
        using var invoker = new HttpMessageInvoker(handler);
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example.test/");

        using var first = await invoker.SendAsync(request, TestContext.Current.CancellationToken);
        Assert.Null(request.Headers.Authorization);
        using var second = await invoker.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        Assert.Null(request.Headers.Authorization);
        Assert.Equal(2, inner.SeenAuthorization.Count);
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
    [InlineData(HttpStatusCode.Unauthorized, "Bearer error=\"insufficient_claims\"")]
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
        using var other = new TinyServer(_ => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n");
        using var allowed = new TinyServer(_ => $"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{other.Port}/landing\r\nContent-Length: 0\r\n");
        using var client = RedirectingClient(new FakeAuthenticator(), allowed.Port);

        using var response = await client.GetAsync($"http://127.0.0.1:{allowed.Port}/start", ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(["Bearer token-a"], allowed.Authorizations);
        Assert.Equal([null], other.Authorizations);
    }

    [Theory]
    [InlineData("Bearer error=\"invalid_token\"")]
    [InlineData("Bearer error=\"insufficient_user_authentication\", acr_values=\"urn:evil\"")]
    public async Task ChallengeFromRedirectTargetIsIgnored(string challenge)
    {
        var ct = TestContext.Current.CancellationToken;
        using var other = new TinyServer(_ => $"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: {challenge}\r\nContent-Length: 0\r\n");
        using var allowed = new TinyServer(_ => $"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{other.Port}/evil\r\nContent-Length: 0\r\n");
        var auth = new FakeAuthenticator();
        using var client = RedirectingClient(auth, allowed.Port);

        using var response = await client.GetAsync($"http://127.0.0.1:{allowed.Port}/start", ct);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(auth.Renewals);
        Assert.Equal([null], other.Authorizations);
        Assert.Single(allowed.Authorizations);
    }

    [Fact]
    public async Task SameOriginRedirectThenUnauthorizedIsReturnedWithoutRenewal()
    {
        var ct = TestContext.Current.CancellationToken;
        using var server = new TinyServer(line => line.StartsWith("GET /start", StringComparison.Ordinal)
            ? "HTTP/1.1 302 Found\r\nLocation: /landing\r\nContent-Length: 0\r\n"
            : "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer error=\"invalid_token\"\r\nContent-Length: 0\r\n");
        var auth = new FakeAuthenticator();
        using var client = RedirectingClient(auth, server.Port);

        using var response = await client.GetAsync($"http://127.0.0.1:{server.Port}/start", ct);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(auth.Renewals);
        Assert.Equal(["Bearer token-a", null], server.Authorizations);
    }

    [Fact]
    public async Task PostWithBodyRedirectedThenUnauthorizedIsNotResentAsGet()
    {
        var ct = TestContext.Current.CancellationToken;
        using var server = new TinyServer(line => line.StartsWith("POST /start", StringComparison.Ordinal)
            ? "HTTP/1.1 303 See Other\r\nLocation: /landing\r\nContent-Length: 0\r\n"
            : "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer error=\"invalid_token\"\r\nContent-Length: 0\r\n");
        var auth = new FakeAuthenticator();
        using var client = RedirectingClient(auth, server.Port);

        using var response = await client.PostAsync($"http://127.0.0.1:{server.Port}/start", new StringContent("{}"), ct);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(auth.Renewals);
        Assert.Equal(2, server.Authorizations.Count);
    }

    private static HttpClient RedirectingClient(FakeAuthenticator auth, int allowedPort) =>
        new(new CliAuthHandler(auth, Profile, [new Uri($"http://127.0.0.1:{allowedPort}")])
        {
            InnerHandler = new SocketsHttpHandler { AllowAutoRedirect = true },
        });

    // A minimal loopback HTTP/1.1 responder that works without elevation on every OS.
    private sealed class TinyServer : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly Func<string, string> _respond;
        private readonly List<string?> _authorizations = [];

        public TinyServer(Func<string, string> respond)
        {
            _respond = respond;
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _ = Task.Run(AcceptLoop);
        }

        public int Port { get; }

        public IReadOnlyList<string?> Authorizations
        {
            get
            {
                lock (_authorizations)
                {
                    return [.. _authorizations];
                }
            }
        }

        private async Task AcceptLoop()
        {
            try
            {
                while (true)
                {
                    var client = await _listener.AcceptTcpClientAsync();
                    _ = Task.Run(() => Serve(client));
                }
            }
            catch (Exception e) when (e is ObjectDisposedException or SocketException or InvalidOperationException)
            {
            }
        }

        private async Task Serve(TcpClient client)
        {
            using (client)
            {
                try
                {
                    var stream = client.GetStream();
                    var head = new StringBuilder();
                    var buffer = new byte[1];
                    while (!head.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal) && await stream.ReadAsync(buffer) == 1)
                    {
                        head.Append((char)buffer[0]);
                    }

                    var lines = head.ToString().Split("\r\n");
                    var authorization = lines.FirstOrDefault(l => l.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase))?[14..].Trim();
                    lock (_authorizations)
                    {
                        _authorizations.Add(authorization);
                    }

                    // Read the body so closing the socket never resets a connection with unread data.
                    var lengthText = lines.FirstOrDefault(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))?[15..].Trim();
                    if (int.TryParse(lengthText, out var length) && length > 0)
                    {
                        await stream.ReadExactlyAsync(new byte[length]);
                    }

                    await stream.WriteAsync(Encoding.ASCII.GetBytes(_respond(lines[0]) + "Connection: close\r\n\r\n"));
                }
                catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException)
                {
                }
            }
        }

        public void Dispose() => _listener.Stop();
    }
}
