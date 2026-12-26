using System.Globalization;
using System.Text;

namespace Bijecta.CliAuth.Core;

// Fixed texts that follow a configuration path in an error message; none may hold a configured value.
internal static class ConfigurationProblem
{
    internal const string Required = "is required.";
    internal const string Identifier = "must be non-blank text without control characters.";
    internal const string Issuer = "must be an absolute HTTPS URL.";
    internal const string IssuerOrLoopback = "must be an absolute HTTPS URL, or an HTTP URL with a literal loopback address.";
    internal const string Origins = "must contain only absolute HTTPS origins, without a path.";
    internal const string OriginsOrLoopback =
        "must contain only absolute HTTPS origins, or HTTP origins with a literal loopback address, without a path.";
    internal const string Scopes = "must contain only scope names without spaces, quotes or backslashes.";
    internal const string CallbackPort = "must be between 0 and 65535.";
    internal const string CallbackPath = "must be a plain path that starts and ends with '/'.";
    internal const string ExpiryMargin = "must be between 0 and 300.";
    internal const string RefreshAhead = "must be between ExpiryMarginSeconds and 1800.";
    internal const string MaxAge = "must be between 0 and 2592000.";
    internal const string EnvironmentVariable = "must be a non-blank variable name without '=' or control characters.";
    internal const string AcrValues = "must contain only non-empty values without spaces.";
    internal const string ClaimsRequest = "must be one JSON object of at most 8 KiB.";
    internal const string Parameters = "must use URL-safe names that the library does not reserve, with non-blank values.";
    internal const string NoProfiles = "must define at least one Profile.";
    internal const string DuplicateProfile = "is defined more than once; Profile names ignore case.";
    internal const string DuplicateHostId = "is set more than once.";
    internal const string UnknownOption = "is not a known option.";
    internal const string WrongType = "has a value of the wrong type.";
    internal const string NotAList = "must be a list.";
    internal const string NotAMap = "must be a map of names to values.";
    internal const string NotASingleValue = "must be a single value, not a list or an object.";
    internal const string ClaimsNotText = "must be a JSON object written as text.";

    private const int MaxSegmentLength = 64;

    // A name from configuration goes into a path only when it is safe to print; otherwise its position stands in.
    internal static string Segment(string name, int position)
    {
        if (name.Length <= MaxSegmentLength)
        {
            try
            {
                var safe = ContractValidation.Identifier(name);
                if (!safe.EnumerateRunes().Any(ChangesLayout))
                {
                    return safe;
                }
            }
            catch (CliAuthException)
            {
                // Unsafe to print.
            }
        }

        return string.Create(CultureInfo.InvariantCulture, $"#{position}");
    }

    // Invisible characters and line breaks that are not control characters can disguise a logged message.
    private static bool ChangesLayout(Rune rune) => Rune.GetUnicodeCategory(rune) is
        UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator;
}
