using Bijecta.CliAuth.Core;
using Xunit.Sdk;

namespace Bijecta.CliAuth.KeyringTests;

// Placeholder for the three per-OS classes: Tasks 7-9 replace it with the real Windows, macOS, and Linux
// keyring tests. One shared class is enough because the support code is the same on every OS.
public sealed class KeyringTestSupportTests
{
    [Fact]
    public void AvailableContinuesWhetherOrNotAKeyringIsRequired()
    {
        KeyringTestSupport.RequireAvailable(ProtectedStoreAvailability.Available, keyringRequired: false);
        KeyringTestSupport.RequireAvailable(ProtectedStoreAvailability.Available, keyringRequired: true);
    }

    [Theory]
    [InlineData(ProtectedStoreAvailability.ServiceMissing)]
    [InlineData(ProtectedStoreAvailability.NoSession)]
    [InlineData(ProtectedStoreAvailability.Locked)]
    [InlineData(ProtectedStoreAvailability.Refused)]
    public void UnavailableSkipsWhenNoKeyringIsRequired(ProtectedStoreAvailability availability)
    {
        // Assert.Throws rethrows xUnit's skip exception to skip this test, so catch it directly.
        var skip = Capture(() => KeyringTestSupport.RequireAvailable(availability, keyringRequired: false));
        Assert.NotNull(skip);
        Assert.IsType<SkipException>(skip);
        Assert.Contains(availability.ToString(), skip.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(ProtectedStoreAvailability.ServiceMissing)]
    [InlineData(ProtectedStoreAvailability.NoSession)]
    [InlineData(ProtectedStoreAvailability.Locked)]
    [InlineData(ProtectedStoreAvailability.Refused)]
    public void UnavailableFailsWhenAKeyringIsRequired(ProtectedStoreAvailability availability)
    {
        var failure = Assert.ThrowsAny<Exception>(() => KeyringTestSupport.RequireAvailable(availability, keyringRequired: true));
        Assert.IsType<FailException>(failure);
        Assert.Contains(availability.ToString(), failure.Message, StringComparison.Ordinal);
    }

    private static Exception? Capture(Action action)
    {
        try { action(); }
        catch (Exception exception) { return exception; }
        return null;
    }
}
