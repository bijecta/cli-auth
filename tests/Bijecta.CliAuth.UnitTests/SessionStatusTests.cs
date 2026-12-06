using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.UnitTests;

public sealed class SessionStatusTests
{
    [Theory]
    [InlineData(61, true, SessionStatusKind.Available)]
    [InlineData(60, true, SessionStatusKind.RefreshRequired)]
    [InlineData(59, true, SessionStatusKind.RefreshRequired)]
    [InlineData(0, true, SessionStatusKind.RefreshRequired)]
    [InlineData(-1, false, SessionStatusKind.ReauthenticationRequired)]
    [InlineData(60, false, SessionStatusKind.ReauthenticationRequired)]
    public void AppliesStrictExpiryBoundaryWithoutNetworkOrRefresh(int seconds, bool hasRefresh, SessionStatusKind expected)
    {
        var clock = new CoreTestData.Clock(CoreTestData.Now);
        var session = CoreTestData.Session(clock.Now.AddSeconds(seconds), hasRefresh ? "synthetic-refresh" : null);
        Assert.Equal(expected, SessionStatusEvaluator.Evaluate(session, clock, TimeSpan.FromSeconds(60)).Kind);
    }

    [Fact]
    public void FakeTimeCanChangeAvailabilityWithoutMutatingTheSession()
    {
        var clock = new CoreTestData.Clock(CoreTestData.Now);
        var session = CoreTestData.Session(clock.Now.AddSeconds(61));
        Assert.Equal(SessionStatusKind.Available, SessionStatusEvaluator.Evaluate(session, clock, TimeSpan.FromSeconds(60)).Kind);
        clock.Now = clock.Now.AddSeconds(1);
        Assert.Equal(SessionStatusKind.RefreshRequired, SessionStatusEvaluator.Evaluate(session, clock, TimeSpan.FromSeconds(60)).Kind);
    }

    [Theory]
    [InlineData(SessionLifecycleState.None, SessionStatusKind.None)]
    [InlineData(SessionLifecycleState.ReauthenticationRequired, SessionStatusKind.ReauthenticationRequired)]
    [InlineData(SessionLifecycleState.Uncertain, SessionStatusKind.Uncertain)]
    public void CredentialFreeMarkersHaveExplicitLocalStatus(SessionLifecycleState state, SessionStatusKind expected)
    {
        var marker = new StoredSession(1, Guid.NewGuid(), state);
        var status = SessionStatusEvaluator.Evaluate(marker, new CoreTestData.Clock(CoreTestData.Now), TimeSpan.Zero);
        Assert.Equal(expected, status.Kind);
        Assert.Null(status.ExpiresAtUtc);
        Assert.Null(status.Subject);
    }

    [Fact]
    public void MissingSessionIsNoneAndOrphanedRefreshIsUncertain()
    {
        var clock = new CoreTestData.Clock(CoreTestData.Now);
        Assert.Equal(SessionStatusKind.None, SessionStatusEvaluator.Evaluate(null, clock, TimeSpan.Zero).Kind);
        var refreshing = CoreTestData.Session(state: SessionLifecycleState.RefreshInProgress);
        Assert.Equal(SessionStatusKind.Uncertain, SessionStatusEvaluator.Evaluate(refreshing, clock, TimeSpan.Zero).Kind);
    }

    [Fact]
    public async Task StatusReportsRecordedContext()
    {
        var fixture = new CoordinatorTestData.Fixture();
        var authTime = CoreTestData.Now.AddMinutes(-1);
        fixture.Protocol.Login = (profile, _, _, _) => Task.FromResult(CoordinatorTestData.Candidate(profile,
            context: new AuthenticationContext("urn:example:mfa", ["pwd", "otp"], authTime, ["urn:example:mfa"])));
        var ct = TestContext.Current.CancellationToken;
        await fixture.Auth().LoginAsync("work", new LoginOptions(), ct);

        var status = await fixture.Auth().GetStatusAsync("work", ct);

        Assert.Equal("urn:example:mfa", status.AuthenticationContext);
        Assert.Equal(["pwd", "otp"], status.AuthenticationMethods);
        Assert.Equal(authTime, status.AuthenticatedAtUtc);
        var listed = (await fixture.Auth().ListSessionsAsync(ct)).Single().Status!;
        Assert.Equal("urn:example:mfa", listed.AuthenticationContext);
    }

    [Fact]
    public async Task EnvironmentOverrideAndSignedOutReportNoContext()
    {
        var profile = CoordinatorTestData.Profile(tokenVariable: "SYNTHETIC_TOKEN");
        var fixture = new CoordinatorTestData.Fixture(profile);
        var ct = TestContext.Current.CancellationToken;
        var auth = new CliAuthenticator([profile], fixture.Store, fixture.Protocol, fixture.Store.Inner, fixture.Browser,
            fixture.Clock, environment: name => name == "SYNTHETIC_TOKEN" ? "synthetic-env-token" : null);
        var status = await auth.GetStatusAsync("work", ct);
        Assert.Equal(SessionStatusKind.EnvironmentOverride, status.Kind);
        Assert.Null(status.AuthenticationContext);
        Assert.Empty(status.AuthenticationMethods);
        Assert.Null(status.AuthenticatedAtUtc);

        var none = await new CoordinatorTestData.Fixture().Auth().GetStatusAsync("work", ct);
        Assert.Null(none.AuthenticationContext);
        Assert.Empty(none.AuthenticationMethods);
    }
}
