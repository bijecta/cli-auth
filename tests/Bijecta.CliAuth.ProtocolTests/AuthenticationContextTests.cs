using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.ProtocolTests;

// The login's ID token is checked against the effective acr_values and max_age, and its context is reported.
public sealed class AuthenticationContextTests
{
    private static readonly string[] Requested = ["urn:a", "urn:b"];

    private static async Task<LoginResult> LoginAsync(BrowserFixture f, bool device, LoginOptions? browserOptions = null,
        string[]? acrValues = null, TimeSpan? maxAge = null)
    {
        var auth = f.Auth();
        var ct = TestContext.Current.CancellationToken;
        if (!device)
        {
            return await auth.LoginAsync("work", browserOptions ?? new LoginOptions(acrValues: acrValues, maxAge: maxAge), ct);
        }

        f.Device = true;
        var login = auth.LoginAsync("work",
            new LoginOptions(LoginFlow.Device, (_, _) => Task.CompletedTask, acrValues: acrValues, maxAge: maxAge), ct);
        await f.Time.AdvanceDelayAsync(5, ct);
        return await login;
    }

    private static async Task AssertStoreEmptyAsync(BrowserFixture f) =>
        Assert.Null(await f.Store.ReadAsync(SessionKey.ForProfile(f.Profile()), TestContext.Current.CancellationToken));

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RequestedAcrReturnedSucceeds(bool device)
    {
        using var f = new BrowserFixture { Acr = "urn:b" };
        var result = await LoginAsync(f, device, acrValues: Requested);
        Assert.Equal("urn:b", result.AuthenticationContext);
    }

    [Theory]
    [InlineData(false, null)]
    [InlineData(false, "urn:c")]
    [InlineData(false, "URN:B")]
    [InlineData(true, null)]
    [InlineData(true, "urn:c")]
    [InlineData(true, "URN:B")]
    public async Task RequestedAcrMissingOrDifferentFails(bool device, string? acr)
    {
        using var f = new BrowserFixture { Acr = acr };
        var error = await Assert.ThrowsAsync<CliAuthException>(() => LoginAsync(f, device, acrValues: Requested));
        Assert.Equal(AuthErrorCode.AuthenticationRequirementNotMet, error.ErrorCode);
        Assert.Equal("Run explicit login with requirements the provider supports.", error.RetryGuidance);
        Assert.Equal("The login's authentication context class did not satisfy the request.", error.Message);
        Assert.DoesNotContain("urn:", error.Message, StringComparison.OrdinalIgnoreCase);
        await AssertStoreEmptyAsync(f);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MaxAgeRequiresFreshAuthTime(bool device)
    {
        var maxAge = TimeSpan.FromSeconds(300);
        // The validator tolerates 60 seconds of clock skew. The device flow's first poll runs 5 seconds after the start.
        var elapsed = device ? 5 : 0;
        using var fresh = new BrowserFixture();
        fresh.AuthTime = fresh.Time.GetUtcNow().AddSeconds(-300 - 60 + 1 + elapsed);
        var result = await LoginAsync(fresh, device, maxAge: maxAge);
        Assert.Equal(fresh.AuthTime.Value, result.AuthenticatedAtUtc);

        using var stale = new BrowserFixture();
        stale.AuthTime = stale.Time.GetUtcNow().AddSeconds(-301 - 60 + elapsed);
        var error = await Assert.ThrowsAsync<CliAuthException>(() => LoginAsync(stale, device, maxAge: maxAge));
        Assert.Equal(AuthErrorCode.AuthenticationRequirementNotMet, error.ErrorCode);
        Assert.Equal("The login was not recent enough for the requested maximum age.", error.Message);
        await AssertStoreEmptyAsync(stale);

        using var missing = new BrowserFixture();
        error = await Assert.ThrowsAsync<CliAuthException>(() => LoginAsync(missing, device, maxAge: maxAge));
        Assert.Equal(AuthErrorCode.AuthenticationRequirementNotMet, error.ErrorCode);
        Assert.Equal("The login was not recent enough for the requested maximum age.", error.Message);
        await AssertStoreEmptyAsync(missing);
    }

    [Fact]
    public async Task AmrIsRecordedNotValidated()
    {
        using var f = new BrowserFixture { Amr = ["pwd", "otp"] };
        var result = await LoginAsync(f, device: false);
        Assert.Equal(["pwd", "otp"], result.AuthenticationMethods);
        Assert.Null(result.AuthenticationContext);
        Assert.Null(result.AuthenticatedAtUtc);
    }

    [Fact]
    public async Task UnknownContextReportsEmpty()
    {
        using var f = new BrowserFixture();
        var result = await LoginAsync(f, device: false);
        Assert.Null(result.AuthenticationContext);
        Assert.Empty(result.AuthenticationMethods);
        Assert.Null(result.AuthenticatedAtUtc);
    }

    [Fact]
    public async Task ClaimsRequestIsNotValidated()
    {
        using var f = new BrowserFixture();
        var result = await LoginAsync(f, device: false, new LoginOptions(claimsRequest: "{\"id_token\":{\"acr\":{\"essential\":true}}}"));
        Assert.Null(result.AuthenticationContext);
    }

    [Fact]
    public async Task NoRequestNoCheck()
    {
        using var f = new BrowserFixture { Acr = "anything" };
        var result = await LoginAsync(f, device: false);
        Assert.Equal("anything", result.AuthenticationContext);
    }

    private static async Task<StoredSession?> ReadAsync(BrowserFixture f) =>
        await f.Store.ReadAsync(SessionKey.ForProfile(f.Profile()), TestContext.Current.CancellationToken);

    [Fact]
    public async Task RefreshReadsContextFromTheRefreshedIdToken()
    {
        using var f = new BrowserFixture { Acr = "urn:b", Amr = ["pwd"] };
        f.AuthTime = f.Time.GetUtcNow().AddSeconds(-30);
        var ct = TestContext.Current.CancellationToken;
        await LoginAsync(f, device: false, acrValues: Requested);
        var login = (await ReadAsync(f))!;
        Assert.Equal(["urn:a", "urn:b"], login.AcceptedAcrValues);

        f.Amr = ["pwd", "otp"];
        f.AuthTime = null;
        f.Time.Advance(TimeSpan.FromMinutes(10));
        await f.Auth().GetAccessTokenAsync("work", ct);

        var refreshed = (await ReadAsync(f))!;
        Assert.Equal("urn:b", refreshed.Acr);
        Assert.Equal(["pwd", "otp"], refreshed.Amr);
        Assert.Equal(login.AuthTime, refreshed.AuthTime);
        Assert.Equal(["urn:a", "urn:b"], refreshed.AcceptedAcrValues);
        Assert.Equal(login.Generation + 1, refreshed.Generation);
    }

    [Fact]
    public async Task RefreshWithAnAcrTheLoginDidNotAcceptKeepsTheSessionAndFails()
    {
        using var f = new BrowserFixture { Acr = "urn:b" };
        var ct = TestContext.Current.CancellationToken;
        await LoginAsync(f, device: false, acrValues: Requested);
        var login = (await ReadAsync(f))!;

        f.Acr = "urn:c";
        f.Time.Advance(TimeSpan.FromMinutes(10));
        var error = await Assert.ThrowsAsync<CliAuthException>(() => f.Auth().GetAccessTokenAsync("work", ct));

        Assert.Equal(AuthErrorCode.ReauthenticationRequired, error.ErrorCode);
        var after = (await ReadAsync(f))!;
        Assert.Equal(login.Generation, after.Generation);
        Assert.Equal(login.RefreshToken, after.RefreshToken);
        Assert.Equal("urn:b", after.Acr);
    }

    [Fact]
    public async Task RefreshDoesNotApplyMaxAge()
    {
        using var f = new BrowserFixture { Acr = "urn:b" };
        f.AuthTime = f.Time.GetUtcNow().AddSeconds(-30);
        var ct = TestContext.Current.CancellationToken;
        await LoginAsync(f, device: false, acrValues: Requested, maxAge: TimeSpan.FromMinutes(5));
        f.Time.Advance(TimeSpan.FromHours(2));
        await f.Auth().GetAccessTokenAsync("work", ct);
        Assert.Equal("urn:b", (await ReadAsync(f))!.Acr);
    }
}
