using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.UnitTests;

public sealed class ProtectedStoreAvailabilityTests
{
    [Fact]
    public void ProtectedStoreAvailabilityValuesAreStable()
    {
        Assert.Equal(["Available", "ServiceMissing", "NoSession", "Locked", "Refused"],
            Enum.GetNames<ProtectedStoreAvailability>());
        Assert.Equal(0, (int)ProtectedStoreAvailability.Available);
        Assert.Equal(1, (int)ProtectedStoreAvailability.ServiceMissing);
        Assert.Equal(2, (int)ProtectedStoreAvailability.NoSession);
        Assert.Equal(3, (int)ProtectedStoreAvailability.Locked);
        Assert.Equal(4, (int)ProtectedStoreAvailability.Refused);
    }
}
