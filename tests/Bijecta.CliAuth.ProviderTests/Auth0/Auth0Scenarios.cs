using System.Text.Json;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.ProviderTests.Harness;
using Microsoft.Playwright;

namespace Bijecta.CliAuth.ProviderTests.Auth0;

// A hosted Auth0 tenant configured as in docs/providers/auth0.md: two first-party native applications (browser and
// device) on a database connection, rotation with no overlap period, and a fixed registered callback port.
public sealed class Auth0Scenarios(BrowserHost host, ITestOutputHelper output) : ProviderScenarios(host, output)
{
    internal static readonly ProviderDefinition Provider = new("Auth0", "AUTH0",
        // First-party applications are not asked for consent, so there is no denial path to test.
        RefreshRotation.Strict, CanDenyConsent: false, ReusesProviderSession: true, DefaultScopes: ["profile", "offline_access"]);

    protected override ProviderDefinition Definition => Provider;
    protected override ILoginPage LoginPage { get; } = new Auth0LoginPage();

    // Optional: the identifier of an Auth0 API (docs/providers/auth0.md). Unset, the scenario skips even when Auth0 is
    // required, because the rest of the Auth0 tests do not need an API.
    private const string AudienceVariable = "CLIAUTH_AUTH0_AUDIENCE";

    [Fact(Timeout = 120_000)]
    public async Task AudienceParameterYieldsAnAccessTokenForTheApi()
    {
        var ct = TestContext.Current.CancellationToken;
        var settings = ResolveSettings();
        var audience = Environment.GetEnvironmentVariable(AudienceVariable)?.Trim();
        if (string.IsNullOrEmpty(audience))
        {
            Assert.Skip($"Set {AudienceVariable} to the identifier of an Auth0 API to run this test.");
        }
        await using var browser = await ProviderBrowser.CreateAsync(Host, LoginPage, settings, ct);
        var profile = new OidcProfile("cliauth-provider-tests", "work", settings.Issuer, settings.ClientId, settings.Scopes,
            PersistenceMode.MemoryOnly, new BrowserCallbackOptions(settings.CallbackPort), refreshAhead: Definition.RefreshAhead,
            additionalAuthorizationParameters: [new("audience", audience)]);
        var auth = new CliAuthenticator([profile], new MemoryTokenStore(), browser: browser);
        await LoginAsync(auth, new LoginOptions(), browser, ct);
        var access = await auth.GetAccessTokenAsync("work", ct);
        // The token is the API's, not this client's: read its claims without validating, only to see who it is for.
        Assert.Contains(audience, AudiencesOf(access.Value));
    }

    private static string[] AudiencesOf(string jwt)
    {
        var parts = jwt.Split('.');
        Assert.Equal(3, parts.Length);
        var payload = parts[1].Replace('-', '+').Replace('_', '/');
        payload = payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=');
        using var document = JsonDocument.Parse(Convert.FromBase64String(payload));
        var aud = document.RootElement.GetProperty("aud");
        return aud.ValueKind == JsonValueKind.Array
            ? [.. aud.EnumerateArray().Select(value => value.GetString()!)]
            : [aud.GetString()!];
    }
}

// Auth0 Universal Login with the "Identifier + Password" authentication profile.
internal sealed class Auth0LoginPage : ILoginPage
{
    private const string Submit = "button[type=submit][name=action][value=default]";

    public async Task CompleteAuthorizationAsync(IPage page, BrowserInteraction interaction, ProviderSettings settings,
        BrowserStage stage, CancellationToken cancellationToken)
    {
        if (interaction != BrowserInteraction.ReuseSession)
        {
            await SignInAsync(page, settings, stage, cancellationToken);
        }
        // Auth0 may ask for consent when the callback is on loopback, which it cannot verify.
        stage.Current = "optional consent";
        var callback = page.GetByText(ProviderBrowser.CallbackText, new() { Exact = true });
        var accept = page.Locator("button[name=action][value=accept]");
        await callback.Or(accept).WaitForAsync(new() { State = WaitForSelectorState.Visible }).WaitAsync(cancellationToken);
        if (await accept.IsVisibleAsync())
        {
            stage.Current = "consent form";
            await accept.ClickAsync().WaitAsync(cancellationToken);
        }
    }

    public async Task CompleteDeviceVerificationAsync(IPage page, DeviceAuthorizationPrompt prompt, bool approve,
        ProviderSettings settings, BrowserStage stage, CancellationToken cancellationToken)
    {
        stage.Current = "user code entry";
        await page.Locator("input[name=code]").FillAsync(prompt.UserCode).WaitAsync(cancellationToken);
        await page.Locator(Submit).ClickAsync().WaitAsync(cancellationToken);
        // Auth0 asks the user to confirm the code before signing in.
        stage.Current = "device confirmation";
        var confirm = page.Locator("button[name=action][value=confirm]");
        await confirm.WaitForAsync(new() { State = WaitForSelectorState.Visible }).WaitAsync(cancellationToken);
        if (!approve)
        {
            await page.Locator("button[name=action][value=cancel]").ClickAsync().WaitAsync(cancellationToken);
            stage.Current = "device answer recorded";
            await confirm.WaitForAsync(new() { State = WaitForSelectorState.Detached }).WaitAsync(cancellationToken);
            return;
        }
        await confirm.ClickAsync().WaitAsync(cancellationToken);
        await SignInAsync(page, settings, stage, cancellationToken);
        stage.Current = "device answer recorded";
        await page.Locator("input#password").WaitForAsync(new() { State = WaitForSelectorState.Detached }).WaitAsync(cancellationToken);
    }

    private static async Task SignInAsync(IPage page, ProviderSettings settings, BrowserStage stage, CancellationToken cancellationToken)
    {
        stage.Current = "username entry";
        await page.Locator("input#username").FillAsync(settings.UserName).WaitAsync(cancellationToken);
        stage.Current = "password entry";
        await page.Locator("input#password").FillAsync(settings.Password).WaitAsync(cancellationToken);
        stage.Current = "credential submission";
        await page.Locator(Submit).ClickAsync().WaitAsync(cancellationToken);
    }
}
