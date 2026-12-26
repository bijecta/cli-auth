using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.UnitTests;

public sealed class ConfigurationPathTests
{
    [Fact]
    public void InvalidOptionNamesThePathAndTheProblem()
    {
        var error = CliAuthException.InvalidOption("Profiles:work:Issuer", ConfigurationProblem.Issuer);

        Assert.Equal("Profiles:work:Issuer must be an absolute HTTPS URL.", error.Message);
        Assert.Equal("Profiles:work:Issuer", error.ConfigurationPath);
        Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
    }

    [Fact]
    public void OtherErrorsHaveNoConfigurationPath() =>
        Assert.Null(new CliAuthException(AuthErrorCode.InvalidConfiguration).ConfigurationPath);

    [Fact]
    public void SafeNamesAreKept()
    {
        var longest = new string('x', 64);

        Assert.Equal("work", ConfigurationProblem.Segment("work", 1));
        Assert.Equal(longest, ConfigurationProblem.Segment(longest, 2));
    }

    [Fact]
    public void UnsafeNamesAreReplacedByTheirPosition()
    {
        // Built here, not in attributes: a lone surrogate does not survive attribute metadata.
        string[] unsafeNames =
        [
            "a\nb", " ", "\ud800", new string('x', 65),
            // Format (also outside the BMP), line separator and paragraph separator.
            "a\u202eb", "a\u200bb", "a\U000E0001b", "a\u2028b", "a\u2029b"
        ];

        foreach (var name in unsafeNames)
        {
            Assert.Equal("#2", ConfigurationProblem.Segment(name, 2));
        }
    }
}
