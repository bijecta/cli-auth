using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Extensions;

namespace Bijecta.CliAuth.Example.Cli.Commands;

internal static class Run
{
    // Exit codes: 0 success; 1 other failure or a non-2xx API answer; 2 configuration or request; 3 login needed;
    // 4 login denied, rejected, timed out, or requirement not met; 5 step-up required; 6 network or protocol; 7 session busy;
    // 8 storage; 130 cancelled.
    internal const int StepUp = 5;

    internal static async Task<int> Execute(Func<Task<int>> action, CancellationToken cancellationToken)
    {
        try
        {
            return await action();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            Console.Error.WriteLine("Cancelled.");
            return 130;
        }
        catch (HttpRequestException)
        {
            // The API could not be reached or the connection failed; the exception text is not shown.
            Console.Error.WriteLine("Could not reach the API; check that it is running and that --api is correct.");
            return 6;
        }
        catch (OperationCanceledException)
        {
            // Not the user's cancellation (handled above): an HttpClient timeout.
            Console.Error.WriteLine("The API request timed out.");
            return 6;
        }
        catch (StepUpRequiredException stepUp)
        {
            // Not a CliAuthException: the API asked for more, the library did not fail. Say how to satisfy it.
            // The values come from the API, so quote anything a shell would interpret, and never echo the claims request.
            var acr = string.Concat(stepUp.Challenge.AcrValues.Select(value => $" --acr {ShellQuote(value)}"));
            var maxAge = stepUp.Challenge.MaxAge is { } age ? $" --max-age {(long)age.TotalSeconds}" : "";
            Console.Error.WriteLine($"Run: bijecta-example login{acr}{maxAge}");
            if (stepUp.Challenge.ClaimsRequest is not null)
            {
                Console.Error.WriteLine("The API also requested specific claims; this example's login cannot pass a claims request.");
            }

            if (Environment.GetEnvironmentVariable(Setup.TokenVariable) is { Length: > 0 })
            {
                Console.Error.WriteLine($"{Setup.TokenVariable} is set and takes precedence over the session, so logging in will not help; unset it first.");
            }

            return StepUp;
        }
        catch (CliAuthException error)
        {
            ExampleOutput.Print(new(Error: error.ErrorCode, Message: error.Message, CorrelationId: error.CorrelationId),
                Console.Error);
            if (error.ErrorCode is AuthErrorCode.ReauthenticationRequired)
            {
                Console.Error.WriteLine("No usable session: run login.");
            }
            return error.ErrorCode switch
            {
                AuthErrorCode.InvalidConfiguration or AuthErrorCode.UnsupportedCapability or
                    AuthErrorCode.DestinationNotAllowed or AuthErrorCode.InvalidRequest => 2,
                AuthErrorCode.ReauthenticationRequired or AuthErrorCode.RefreshOutcomeUnknown => 3,
                AuthErrorCode.AccessDenied or AuthErrorCode.BrowserUnavailable or AuthErrorCode.CallbackRejected or
                    AuthErrorCode.LoginTimedOut or AuthErrorCode.AuthenticationRequirementNotMet => 4,
                AuthErrorCode.DiscoveryFailed or AuthErrorCode.NetworkFailure or AuthErrorCode.ProtocolFailure or
                    AuthErrorCode.TokenLifetimeTooShort => 6,
                AuthErrorCode.SessionBusy or AuthErrorCode.OperationSuperseded => 7,
                // Moved from the sample's 5, which this CLI reserves for step-up.
                AuthErrorCode.StorageUnavailable or AuthErrorCode.StorageCorrupt or AuthErrorCode.UnsupportedSchema or
                    AuthErrorCode.StorageInsecure => 8,
                _ => 1
            };
        }
    }

    private static string ShellQuote(string value) =>
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is ':' or '.' or '_' or '-' or '/')
            ? value
            : "'" + value.Replace("'", "'\\''") + "'";
}
