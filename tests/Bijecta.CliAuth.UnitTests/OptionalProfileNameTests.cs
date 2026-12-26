using Bijecta.CliAuth.Core;
using static Bijecta.CliAuth.UnitTests.CoordinatorTestData;

namespace Bijecta.CliAuth.UnitTests;

public sealed class OptionalProfileNameTests
{
    public enum Operation { Login, Token, Renew, Status, Logout }

    private const string NameRequired = "A Profile name is required because several Profiles are configured.";

    [Theory]
    [InlineData(Operation.Login)]
    [InlineData(Operation.Token)]
    [InlineData(Operation.Renew)]
    [InlineData(Operation.Status)]
    [InlineData(Operation.Logout)]
    public async Task OneProfileNeedsNoName(Operation operation)
    {
        var ct = TestContext.Current.CancellationToken;
        var fixture = new Fixture();
        var auth = fixture.Auth();
        if (operation != Operation.Login)
        {
            await fixture.SeedAsync(Session(fixture.Profile));
        }

        switch (operation)
        {
            case Operation.Login:
                var login = await auth.LoginAsync(new LoginOptions(), ct);
                Assert.Equal("synthetic-subject", login.Subject);
                Assert.Equal("synthetic-access-synthetic-subject", (await auth.GetAccessTokenAsync("work", ct)).Value);
                break;
            case Operation.Token:
                Assert.Equal("synthetic-cached-access", (await auth.GetAccessTokenAsync(ct)).Value);
                break;
            case Operation.Renew:
                var rejected = await auth.GetAccessTokenAsync("work", ct);
                var renewed = await auth.RenewAccessTokenAsync(rejected, ct);
                Assert.Equal(1, fixture.Protocol.RefreshCalls);
                Assert.Equal(renewed.Value, (await auth.GetAccessTokenAsync("work", ct)).Value);
                break;
            case Operation.Status:
                Assert.Equal((await auth.GetStatusAsync("work", ct)).Kind, (await auth.GetStatusAsync(ct)).Kind);
                Assert.Equal(SessionStatusKind.Available, (await auth.GetStatusAsync(ct)).Kind);
                break;
            case Operation.Logout:
                Assert.True((await auth.LogoutAsync(new LogoutOptions(), ct)).LocalSessionRemoved);
                Assert.Equal(SessionStatusKind.None, (await auth.GetStatusAsync("work", ct)).Kind);
                break;
        }
    }

    [Theory]
    [InlineData(Operation.Login)]
    [InlineData(Operation.Token)]
    [InlineData(Operation.Renew)]
    [InlineData(Operation.Status)]
    [InlineData(Operation.Logout)]
    public async Task SeveralProfilesNeedAName(Operation operation)
    {
        var store = new Store();
        var protocol = new Protocol();
        var auth = new CliAuthenticator([Profile(), Profile("other")], store, protocol, store.Inner);

        foreach (var call in new[] { () => CallAsync(auth, operation, null), () => CallWithoutNameAsync(auth, operation) })
        {
            var error = await Assert.ThrowsAsync<CliAuthException>(call);
            Assert.Equal(AuthErrorCode.InvalidRequest, error.ErrorCode);
            Assert.Equal(NameRequired, error.Message);
            Assert.Null(error.ConfigurationPath);
        }

        Assert.Equal(0, store.Reads);
        Assert.Equal(0, store.Writes);
        Assert.Equal(0, store.Deletes);
        Assert.Equal(0, protocol.LoginCalls);
        Assert.Equal(0, protocol.RefreshCalls);
        Assert.Equal(0, protocol.RevokeCalls);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public async Task ABlankNameIsAnError(string name) => await AssertRejectedAsync(name);

    [Fact]
    public async Task AnUnknownNameIsAnError() => await AssertRejectedAsync("other");

    private static async Task AssertRejectedAsync(string name)
    {
        var fixture = new Fixture();
        var auth = fixture.Auth();
        foreach (var operation in Enum.GetValues<Operation>())
        {
            var error = await Assert.ThrowsAsync<CliAuthException>(() => CallAsync(auth, operation, name));
            Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
        }
        Assert.Equal(0, fixture.Store.Reads);
        Assert.Equal(0, fixture.Protocol.LoginCalls);
    }

    private static Task CallAsync(ICliAuthenticator auth, Operation operation, string? name)
    {
        var ct = TestContext.Current.CancellationToken;
        return operation switch
        {
            Operation.Login => auth.LoginAsync(name, new LoginOptions(), ct),
            Operation.Token => auth.GetAccessTokenAsync(name, ct),
            Operation.Renew => auth.RenewAccessTokenAsync(name, new AccessToken("synthetic-rejected", CoreTestData.Now), ct),
            Operation.Status => auth.GetStatusAsync(name, ct),
            Operation.Logout => auth.LogoutAsync(name, new LogoutOptions(), ct),
            _ => throw new ArgumentOutOfRangeException(nameof(operation))
        };
    }

    private static Task CallWithoutNameAsync(ICliAuthenticator auth, Operation operation)
    {
        var ct = TestContext.Current.CancellationToken;
        return operation switch
        {
            Operation.Login => auth.LoginAsync(new LoginOptions(), ct),
            Operation.Token => auth.GetAccessTokenAsync(ct),
            Operation.Renew => auth.RenewAccessTokenAsync(new AccessToken("synthetic-rejected", CoreTestData.Now), ct),
            Operation.Status => auth.GetStatusAsync(ct),
            Operation.Logout => auth.LogoutAsync(new LogoutOptions(), ct),
            _ => throw new ArgumentOutOfRangeException(nameof(operation))
        };
    }
}
