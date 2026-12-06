using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.File;
using Bijecta.CliAuth.Storage.Internal;

namespace Bijecta.CliAuth.StorageTests;

public sealed class SessionFileSerializerTests
{
    private static readonly SessionKey Key = new(new string('a', 64));
    private static readonly Guid Epoch = Guid.Parse("7348885f-33f4-43b0-b636-4c40eb5dd4a2");
    private static StoredSession Session(SessionLifecycleState state = SessionLifecycleState.Active, string? refresh = "synthetic-refresh") =>
        new(7, Epoch, state, new AccessToken("synthetic-access", new DateTimeOffset(2031, 1, 2, 12, 0, 0, TimeSpan.FromHours(2)), ["profile", "openid"]),
            refresh, new Uri("https://issuer.example.test/Realm/"), "sample-cli", "synthetic-subject");

    [Theory]
    [InlineData(SessionLifecycleState.Active, true)]
    [InlineData(SessionLifecycleState.Active, false)]
    [InlineData(SessionLifecycleState.RefreshInProgress, true)]
    public void CompactUtf8RoundTripPreservesCompleteSession(SessionLifecycleState state, bool refresh)
    {
        var session = Session(state, refresh ? "synthetic-refresh" : null);
        var bytes = SessionFileSerializer.Serialize(Key, session);
        var text = Encoding.UTF8.GetString(bytes);
        Assert.DoesNotContain('\n', text);
        Assert.DoesNotContain("  ", text);
        Assert.False(bytes.AsSpan().StartsWith(Encoding.UTF8.Preamble));
        var result = SessionFileSerializer.Deserialize(Key, bytes);
        Assert.Equal(session.SchemaVersion, result.SchemaVersion);
        Assert.Equal(7, result.Generation);
        Assert.Equal(Epoch, result.Epoch);
        Assert.Equal(state, result.State);
        Assert.Equal(session.Issuer!.OriginalString, result.Issuer!.OriginalString);
        Assert.Equal(session.ClientId, result.ClientId);
        Assert.Equal(session.Subject, result.Subject);
        Assert.Equal("synthetic-access", result.AccessToken!.Value);
        Assert.Equal(session.AccessToken!.ExpiresAtUtc, result.AccessToken.ExpiresAtUtc);
        Assert.Equal(TimeSpan.Zero, result.AccessToken.ExpiresAtUtc!.Value.Offset);
        Assert.Equal(["openid", "profile"], result.AccessToken.GrantedScopes);
        Assert.Equal("Bearer", result.AccessToken.TokenType);
        Assert.Equal(session.RefreshToken, result.RefreshToken);
        using var json = JsonDocument.Parse(bytes);
        Assert.Equal(Key.Value, json.RootElement.GetProperty("sessionKey").GetString());
        Assert.False(json.RootElement.TryGetProperty("idToken", out _));
        Assert.False(json.RootElement.TryGetProperty("profile", out _));
    }

    [Theory]
    [InlineData(SessionLifecycleState.None)]
    [InlineData(SessionLifecycleState.ReauthenticationRequired)]
    [InlineData(SessionLifecycleState.Uncertain)]
    public void CredentialFreeStatesRetainOnlyMutationMetadata(SessionLifecycleState state)
    {
        var bytes = SessionFileSerializer.Serialize(Key, new StoredSession(9, Epoch, state));
        using var json = JsonDocument.Parse(bytes);
        Assert.Equal(5, json.RootElement.EnumerateObject().Count());
        var result = SessionFileSerializer.Deserialize(Key, bytes);
        Assert.Equal(state, result.State);
        Assert.Equal(9, result.Generation);
        Assert.Equal(Epoch, result.Epoch);
        Assert.Null(result.AccessToken);
        Assert.Null(result.RefreshToken);
        Assert.Null(result.Subject);
        Assert.Null(result.Issuer);
        Assert.Null(result.ClientId);
    }

    [Fact]
    public void ObtainedTimeRoundTripsAndOlderRecordsWithoutItStillRead()
    {
        var obtained = new DateTimeOffset(2031, 1, 2, 9, 0, 0, TimeSpan.Zero);
        var session = new StoredSession(7, Epoch, SessionLifecycleState.Active,
            new AccessToken("synthetic-access", obtained.AddHours(1), ["openid"], obtainedAtUtc: obtained.ToOffset(TimeSpan.FromHours(2))),
            "synthetic-refresh", new Uri("https://issuer.example.test/Realm/"), "sample-cli", "synthetic-subject");
        var restored = SessionFileSerializer.Deserialize(Key, SessionFileSerializer.Serialize(Key, session));
        Assert.Equal(obtained, restored.AccessToken!.ObtainedAtUtc);
        Assert.Equal(TimeSpan.Zero, restored.AccessToken.ObtainedAtUtc!.Value.Offset);

        // Records written before refresh support have no obtained time.
        var older = Document();
        Assert.False(older["accessToken"]!.AsObject().ContainsKey("obtainedAtUtc"));
        Assert.Null(Decode(older).AccessToken!.ObtainedAtUtc);
    }

    private static StoredSession WithContext(string? acr, string[]? amr, DateTimeOffset? authTime, string[]? accepted) =>
        new(7, Epoch, SessionLifecycleState.Active,
            new AccessToken("synthetic-access", new DateTimeOffset(2031, 1, 2, 12, 0, 0, TimeSpan.Zero), ["openid"]),
            "synthetic-refresh", new Uri("https://issuer.example.test/Realm/"), "sample-cli", "synthetic-subject",
            acr: acr, amr: amr, authTime: authTime, acceptedAcrValues: accepted);

    [Fact]
    public void AuthenticationObjectRoundTrips()
    {
        var authTime = new DateTimeOffset(2031, 1, 2, 9, 30, 0, TimeSpan.FromHours(2));
        var session = WithContext("urn:example:mfa", ["pwd", "otp"], authTime, ["urn:example:mfa", "urn:example:hw"]);
        var bytes = SessionFileSerializer.Serialize(Key, session);
        using (var json = JsonDocument.Parse(bytes))
        {
            var auth = json.RootElement.GetProperty("authentication");
            Assert.Equal("urn:example:mfa", auth.GetProperty("acr").GetString());
            Assert.Equal(1, json.RootElement.GetProperty("schemaVersion").GetInt32());
        }
        var restored = SessionFileSerializer.Deserialize(Key, bytes);
        Assert.Equal("urn:example:mfa", restored.Acr);
        Assert.Equal(["pwd", "otp"], restored.Amr);
        Assert.Equal(authTime.ToUniversalTime(), restored.AuthTime);
        Assert.Equal(TimeSpan.Zero, restored.AuthTime!.Value.Offset);
        Assert.Equal(["urn:example:mfa", "urn:example:hw"], restored.AcceptedAcrValues);
    }

    [Fact]
    public void RecordWithoutAuthenticationObjectStillReads()
    {
        // Written by the milestone 4 serializer.
        const string Json = "{\"schemaVersion\":1,\"sessionKey\":\"" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
            "\",\"generation\":7,\"epoch\":\"7348885f-33f4-43b0-b636-4c40eb5dd4a2\",\"state\":\"Active\"," +
            "\"issuer\":\"https://issuer.example.test/Realm/\",\"clientId\":\"sample-cli\",\"subject\":\"synthetic-subject\"," +
            "\"accessToken\":{\"value\":\"synthetic-access\",\"expiresAtUtc\":\"2031-01-02T12:00:00+00:00\"," +
            "\"grantedScopes\":[\"openid\"],\"tokenType\":\"Bearer\"},\"refreshToken\":\"synthetic-refresh\"}";
        var restored = SessionFileSerializer.Deserialize(Key, Encoding.UTF8.GetBytes(Json));
        Assert.Null(restored.Acr);
        Assert.Empty(restored.Amr);
        Assert.Null(restored.AuthTime);
        Assert.Empty(restored.AcceptedAcrValues);
    }

    [Fact]
    public void AuthenticationObjectOmittedWhenEmpty()
    {
        using var json = JsonDocument.Parse(SessionFileSerializer.Serialize(Key, WithContext(null, null, null, null)));
        Assert.False(json.RootElement.TryGetProperty("authentication", out _));
        using var partial = JsonDocument.Parse(SessionFileSerializer.Serialize(Key, WithContext("urn:a", null, null, null)));
        var auth = partial.RootElement.GetProperty("authentication");
        Assert.Equal("urn:a", auth.GetProperty("acr").GetString());
        Assert.False(auth.TryGetProperty("amr", out _));
        Assert.False(auth.TryGetProperty("authTime", out _));
        Assert.False(auth.TryGetProperty("acceptedAcrValues", out _));
    }

    [Fact]
    public void UnknownAuthenticationFieldIsCorrupt()
    {
        var document = Document();
        document["authentication"] = new JsonObject { ["acr"] = "urn:a", ["extra"] = "x" };
        AssertCorrupt(() => Decode(document));
    }

    [Fact]
    public void IntentionalFileSerializationDoesNotChangeCoreDiagnosticRedaction()
    {
        var session = Session();
        var file = Encoding.UTF8.GetString(SessionFileSerializer.Serialize(Key, session));
        Assert.Contains("synthetic-access", file);
        Assert.Contains("synthetic-refresh", file);
        Assert.DoesNotContain("synthetic-access", JsonSerializer.Serialize(session.AccessToken));
        Assert.DoesNotContain("synthetic-refresh", JsonSerializer.Serialize(session));
        Assert.DoesNotContain("synthetic", session.ToString());
    }

    [Fact]
    public void AnotherSessionKeyCannotReadTheEnvelope()
    {
        var bytes = SessionFileSerializer.Serialize(Key, Session());
        AssertCorrupt(() => SessionFileSerializer.Deserialize(new SessionKey(new string('b', 64)), bytes));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    public void UnsupportedSchemaIsReportedWithoutTryingToLoadCredentials(int version)
    {
        var document = Document();
        document["schemaVersion"] = version;
        document["futureField"] = "synthetic-future-content";
        var error = Assert.Throws<CliAuthException>(() => Decode(document));
        Assert.Equal(AuthErrorCode.UnsupportedSchema, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    [Theory]
    [InlineData("missing_version")]
    [InlineData("missing_generation")]
    [InlineData("negative_generation")]
    [InlineData("empty_epoch")]
    [InlineData("numeric_state")]
    [InlineData("unknown_state")]
    [InlineData("missing_access")]
    [InlineData("missing_expiry")]
    [InlineData("wrong_type")]
    [InlineData("expiry_no_offset")]
    [InlineData("expiry_non_utc")]
    [InlineData("obtained_non_utc")]
    [InlineData("obtained_after_expiry")]
    [InlineData("obtained_null")]
    [InlineData("missing_issuer")]
    [InlineData("null_refresh")]
    [InlineData("unknown_field")]
    [InlineData("marker_credentials")]
    public void InvalidEnvelopesFailWithoutRawDiagnostics(string scenario)
    {
        var document = Document();
        switch (scenario)
        {
            case "missing_version": document.Remove("schemaVersion"); break;
            case "missing_generation": document.Remove("generation"); break;
            case "negative_generation": document["generation"] = -1; break;
            case "empty_epoch": document["epoch"] = Guid.Empty; break;
            case "numeric_state": document["state"] = "1"; break;
            case "unknown_state": document["state"] = "synthetic-secret-state"; break;
            case "missing_access": document.Remove("accessToken"); break;
            case "missing_expiry": document["accessToken"]!.AsObject().Remove("expiresAtUtc"); break;
            case "wrong_type": document["accessToken"]!["tokenType"] = "DPoP"; break;
            case "expiry_no_offset": document["accessToken"]!["expiresAtUtc"] = "2031-01-02T12:00:00"; break;
            case "expiry_non_utc": document["accessToken"]!["expiresAtUtc"] = "2031-01-02T12:00:00+02:00"; break;
            case "obtained_non_utc": document["accessToken"]!["obtainedAtUtc"] = "2031-01-02T09:00:00+02:00"; break;
            case "obtained_after_expiry": document["accessToken"]!["obtainedAtUtc"] = "2031-01-02T11:00:00Z"; break;
            case "obtained_null": document["accessToken"]!["obtainedAtUtc"] = null; break;
            case "missing_issuer": document.Remove("issuer"); break;
            case "null_refresh": document["refreshToken"] = null; break;
            case "unknown_field": document["idToken"] = "synthetic-id-token"; break;
            default: document["state"] = "None"; break;
        }
        AssertCorrupt(() => Decode(document));
    }

    [Theory]
    [InlineData("")]
    [InlineData("{")]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("{\"schemaVersion\":1,\"schemaVersion\":2}")]
    public void MalformedOrAmbiguousJsonIsRejected(string text) =>
        AssertCorrupt(() => SessionFileSerializer.Deserialize(Key, Encoding.UTF8.GetBytes(text)));

    [Fact]
    public void DuplicateTokenPropertiesAreRejected()
    {
        var text = Encoding.UTF8.GetString(SessionFileSerializer.Serialize(Key, Session()));
        text = text.Replace("\"value\":\"synthetic-access\"", "\"value\":\"synthetic-access\",\"value\":\"synthetic-second\"", StringComparison.Ordinal);
        AssertCorrupt(() => SessionFileSerializer.Deserialize(Key, Encoding.UTF8.GetBytes(text)));
    }

    [Fact]
    public void DocumentSizeIsBoundedInBothDirections()
    {
        AssertCorrupt(() => SessionFileSerializer.Deserialize(Key, new byte[SessionFileSerializer.MaxDocumentBytes + 1]));
        var large = new StoredSession(0, Epoch, SessionLifecycleState.Active,
            new AccessToken(new string('x', SessionFileSerializer.MaxDocumentBytes), DateTimeOffset.UtcNow),
            issuer: new Uri("https://issuer.example.test"), clientId: "cli", subject: "subject");
        Assert.Equal(AuthErrorCode.InvalidRequest,
            Assert.Throws<CliAuthException>(() => SessionFileSerializer.Serialize(Key, large)).ErrorCode);
    }

    private static JsonObject Document() => JsonNode.Parse(SessionFileSerializer.Serialize(Key, Session()))!.AsObject();
    private static StoredSession Decode(JsonObject document) =>
        SessionFileSerializer.Deserialize(Key, JsonSerializer.SerializeToUtf8Bytes(document));

    private static void AssertCorrupt(Action action)
    {
        var error = Assert.Throws<CliAuthException>(action);
        Assert.Equal(AuthErrorCode.StorageCorrupt, error.ErrorCode);
        Assert.Null(error.InnerException);
        Assert.DoesNotContain("synthetic", error.ToString());
    }
}
