using System.Diagnostics;
using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.Extensions;

/// <summary>The stronger-authentication requirements an API asked for in a <c>WWW-Authenticate</c> challenge.</summary>
[DebuggerDisplay("StepUpChallenge")]
public sealed class StepUpChallenge
{
    internal StepUpChallenge(IReadOnlyList<string> acrValues, TimeSpan? maxAge, string? claimsRequest)
    {
        AcrValues = acrValues;
        MaxAge = maxAge;
        ClaimsRequest = claimsRequest;
    }

    /// <summary>The requested authentication context class references; empty when the API named none.</summary>
    public IReadOnlyList<string> AcrValues { get; }

    /// <summary>The requested maximum authentication age, or <see langword="null"/> when none was named.</summary>
    public TimeSpan? MaxAge { get; }

    /// <summary>The decoded OIDC <c>claims</c> request JSON object, or <see langword="null"/>; excluded from diagnostics.</summary>
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    public string? ClaimsRequest { get; }

    /// <summary>Builds login options that carry these requirements; browser login also forces reauthentication.</summary>
    /// <param name="flow">The flow the host will use; the library never changes it.</param>
    /// <param name="deviceAuthorizationHandler">The presentation hook, required for the device flow.</param>
    public LoginOptions ToLoginOptions(LoginFlow flow = LoginFlow.Browser,
        Func<DeviceAuthorizationPrompt, CancellationToken, Task>? deviceAuthorizationHandler = null) =>
        new(flow, deviceAuthorizationHandler,
            forceReauthentication: flow == LoginFlow.Browser,
            acrValues: AcrValues.Count == 0 ? null : AcrValues,
            maxAge: MaxAge,
            claimsRequest: ClaimsRequest);

    /// <summary>Formats without the claims request.</summary>
    public override string ToString() => nameof(StepUpChallenge);
}
