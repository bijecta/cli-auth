using System.Net;
using System.Security.Authentication;
using System.Text;
using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.ProtocolTests;

// The host handler is Core's innermost transport, reached only through the public constructor.
public sealed class CustomTransportTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string Metadata = BrowserFixture.Issuer + "/.well-known/openid-configuration";

    private static CliAuthenticator Public(BrowserFixture f, HttpMessageHandler handler) =>
        new(new CliAuthSettings { HostId = "protocol-tests", Profiles = { ["work"] = f.Settings() } }, f.Store,
            PersistenceMode.MemoryOnly, browser: f, timeProvider: f.Time, httpMessageHandler: handler);

    [Fact]
    public async Task PublicConstructorRoutesDiscoveryLoginRefreshAndRevocationThroughHandler()
    {
        using var f = new BrowserFixture();
        f.ChangeMetadata = m => { m["revocation_endpoint"] = BrowserFixture.Issuer + "/revoke"; return m; };
        using var recorder = new RecordingHandler { InnerHandler = f };
        var auth = Public(f, recorder);

        await auth.LoginAsync("work", new LoginOptions(), Ct);
        f.Time.Advance(TimeSpan.FromSeconds(250));
        Assert.Equal("synthetic-access", (await auth.GetAccessTokenAsync("work", Ct)).Value);
        Assert.Equal("refresh_token", f.Exchange!["grant_type"]);
        var logout = await auth.LogoutAsync("work", new LogoutOptions(revokeRefreshToken: true), Ct);

        Assert.Contains("GET " + Metadata, recorder.Requests);
        Assert.Contains("GET " + BrowserFixture.Issuer + "/keys", recorder.Requests);
        Assert.Equal(2, recorder.Requests.Count(r => r == "POST " + BrowserFixture.Issuer + "/token"));
        Assert.Equal(f.MetadataCalls + f.KeyCalls + f.TokenCalls, recorder.Requests.Count);
        // Remote revocation is still deferred in Core (the adapter reports Unsupported without a request).
        // When it lands it uses the same transport; this assertion then becomes one POST and Succeeded.
        Assert.Equal(RevocationOutcome.Unsupported, logout.RevocationOutcome);
        Assert.DoesNotContain("POST " + BrowserFixture.Issuer + "/revoke", recorder.Requests);
    }

    [Fact(Timeout = 15_000)]
    public async Task PublicConstructorDeviceLoginUsesHandler()
    {
        using var f = new BrowserFixture { Device = true };
        f.ChangeMetadata = m =>
        {
            m.Remove("authorization_endpoint");
            m.Remove("response_types_supported");
            return m;
        };
        using var recorder = new RecordingHandler { InnerHandler = f };
        var auth = Public(f, recorder);

        var login = auth.LoginAsync("work", new LoginOptions(LoginFlow.Device, (_, _) => Task.CompletedTask), TestContext.Current.CancellationToken);
        await f.Time.AdvanceDelayAsync(5, TestContext.Current.CancellationToken);
        Assert.Equal("test-subject", (await login).Subject);

        Assert.Contains("POST " + BrowserFixture.Issuer + "/device", recorder.Requests);
        Assert.Contains("POST " + BrowserFixture.Issuer + "/token", recorder.Requests);
        Assert.Equal(0, f.BrowserCalls);
    }

    [Theory]
    [InlineData("http")]
    [InlineData("invalid_operation")]
    [InlineData("authentication")]
    [InlineData("null")]
    public async Task CustomHandlerFailuresMapToNetworkFailure(string failure)
    {
        using var f = new BrowserFixture();
        using var handler = new BackchannelTests.Handler((_, _) => failure switch
        {
            "http" => throw new HttpRequestException("synthetic"),
            "invalid_operation" => throw new InvalidOperationException("synthetic"),
            "authentication" => throw new AuthenticationException("synthetic"),
            _ => Task.FromResult<HttpResponseMessage>(null!)
        });
        var error = await Assert.ThrowsAsync<CliAuthException>(() => Public(f, handler).LoginAsync("work", new LoginOptions(), Ct));
        Assert.Equal(AuthErrorCode.NetworkFailure, error.ErrorCode);
        Assert.Equal(0, f.BrowserCalls);
    }

    [Fact]
    public async Task CustomHandlerRedirectIsNotFollowed()
    {
        const string other = "https://issuer.example.test/other/.well-known/openid-configuration";
        using var f = new BrowserFixture();
        using var recorder = new RecordingHandler { InnerHandler = f };
        f.Override = (request, _) =>
        {
            var reply = new HttpResponseMessage(HttpStatusCode.Found);
            reply.Headers.Location = new Uri(other);
            return Task.FromResult(reply);
        };
        var error = await Assert.ThrowsAsync<CliAuthException>(() => Public(f, recorder).LoginAsync("work", new LoginOptions(), Ct));
        Assert.Equal(AuthErrorCode.DiscoveryFailed, error.ErrorCode);
        Assert.Equal(["GET " + Metadata], recorder.Requests);
        Assert.DoesNotContain("GET " + other, recorder.Requests);
    }

    [Fact]
    public async Task CustomHandlerDoesNotRelaxEndpointOriginChecks()
    {
        using var f = new BrowserFixture();
        f.ChangeMetadata = m => { m["token_endpoint"] = "https://other.example.test/token"; return m; };
        using var recorder = new RecordingHandler { InnerHandler = f };
        var error = await Assert.ThrowsAsync<CliAuthException>(() => Public(f, recorder).LoginAsync("work", new LoginOptions(), Ct));
        Assert.Equal(AuthErrorCode.DestinationNotAllowed, error.ErrorCode);
        Assert.DoesNotContain(recorder.Requests, r => r.Contains("other.example.test", StringComparison.Ordinal));
        Assert.Equal(0, f.BrowserCalls);
    }

    [Fact]
    public async Task CustomHandlerOversizeBodyIsRejected()
    {
        using var f = new BrowserFixture();
        f.Override = (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(new string(' ', 1024 * 1024 + 1), Encoding.UTF8, "application/json")
        });
        var error = await Assert.ThrowsAsync<CliAuthException>(() => Public(f, f).LoginAsync("work", new LoginOptions(), Ct));
        Assert.Equal(AuthErrorCode.ProtocolFailure, error.ErrorCode);
    }

    [Fact(Timeout = 15_000)]
    public async Task CustomHandlerDeadlineStillApplies()
    {
        using var f = new BrowserFixture();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        f.Override = async (_, ct) =>
        {
            entered.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            throw new InvalidOperationException();
        };
        var login = Public(f, f).LoginAsync("work", new LoginOptions(), TestContext.Current.CancellationToken);
        await entered.Task.WaitAsync(TestContext.Current.CancellationToken);
        f.Time.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal(AuthErrorCode.NetworkFailure, (await Assert.ThrowsAsync<CliAuthException>(() => login)).ErrorCode);
    }

    [Fact]
    public async Task HandlerIsNotDisposedByCore()
    {
        using var f = new BrowserFixture();
        using var recorder = new RecordingHandler { InnerHandler = f };
        var auth = Public(f, recorder);

        await auth.LoginAsync("work", new LoginOptions(), Ct);
        f.Time.Advance(TimeSpan.FromSeconds(250));
        await auth.GetAccessTokenAsync("work", Ct);
        await auth.LogoutAsync("work", new LogoutOptions(revokeRefreshToken: true), Ct);

        Assert.False(recorder.Disposed);
        Assert.Equal(2, f.TokenCalls);
    }

    private sealed class RecordingHandler : DelegatingHandler
    {
        private readonly Lock _gate = new();
        private readonly List<string> _requests = [];
        internal bool Disposed { get; private set; }
        internal IReadOnlyList<string> Requests { get { lock (_gate) { return [.. _requests]; } } }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var uri = request.RequestUri!.AbsoluteUri;
            lock (_gate) { _requests.Add(request.Method.Method + " " + uri); }
            return uri == BrowserFixture.Issuer + "/revoke"
                ? Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK))
                : base.SendAsync(request, ct);
        }

        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            base.Dispose(disposing);
        }
    }
}
