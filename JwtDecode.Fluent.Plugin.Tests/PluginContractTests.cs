using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Blast.Core;
using Blast.Core.Interfaces;
using Blast.Core.Objects;
using Xunit;

namespace JwtDecode.Fluent.Plugin.Tests;

public sealed class PluginContractTests
{
    // jwt.io example token: {"alg":"HS256","typ":"JWT"}.{"sub":"1234567890","name":"John Doe","iat":1516239022}
    private const string ValidToken =
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ." +
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    // Token with far-future exp (year 2286) so it stays valid in tests
    // {"alg":"RS256","typ":"JWT"}.{"sub":"user@test.com","iss":"https://auth.test.com","aud":"myapp","exp":9999999999,"iat":1704067200,"roles":["admin","user"]}
    private const string TokenWithExp =
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9." +
        "eyJzdWIiOiJ1c2VyQHRlc3QuY29tIiwiaXNzIjoiaHR0cHM6Ly9hdXRoLnRlc3QuY29tIiwiYXVkIjoibXlhcHAiLCJleHAiOjk5OTk5OTk5OTksImlhdCI6MTcwNDA2NzIwMCwicm9sZXMiOlsiYWRtaW4iLCJ1c2VyIl19." +
        "fakesig";

    // Token with past exp (expired)
    // {"alg":"HS256","typ":"JWT"}.{"sub":"expired","exp":1000000000}
    private const string ExpiredToken =
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
        "eyJzdWIiOiJleHBpcmVkIiwiZXhwIjoxMDAwMDAwMDAwfQ." +
        "sig";

    [Fact]
    public void SearchApp_implements_ISearchApplication_with_parameterless_ctor()
    {
        Type appType = typeof(JwtDecodeSearchApp);
        Assert.True(typeof(ISearchApplication).IsAssignableFrom(appType));
        Assert.NotNull(appType.GetConstructor(Type.EmptyTypes));
    }

    [Fact]
    public void GetApplicationInfo_returns_valid_metadata()
    {
        var app = new JwtDecodeSearchApp();
        SearchApplicationInfo info = app.GetApplicationInfo();

        Assert.NotNull(info);
        Assert.NotNull(info.DefaultSearchTags);
        Assert.NotEmpty(info.DefaultSearchTags);
        Assert.True(info.SearchTagOnly);
        Assert.Equal("JWT Decoder", info.Name);
    }

    [Fact]
    public async Task SearchAsync_returns_results_for_valid_token()
    {
        var app = new JwtDecodeSearchApp();
        string tag = app.GetApplicationInfo().DefaultSearchTags.First().Name;
        var request = new SearchRequest(ValidToken, tag, SearchType.SearchAll);

        var results = new List<ISearchResult>();
        await foreach (ISearchResult r in app.SearchAsync(request, CancellationToken.None))
            results.Add(r);

        // Overview + 3 claims (sub, name, iat) + Full Payload + Full Header + Signature = 7
        Assert.Equal(7, results.Count);
    }

    [Fact]
    public async Task SearchAsync_first_result_is_overview()
    {
        var app = new JwtDecodeSearchApp();
        string tag = app.GetApplicationInfo().DefaultSearchTags.First().Name;
        var request = new SearchRequest(ValidToken, tag, SearchType.SearchAll);

        ISearchResult first = null;
        await foreach (ISearchResult r in app.SearchAsync(request, CancellationToken.None))
        {
            first = r;
            break;
        }

        Assert.NotNull(first);
        Assert.Contains("HS256", first.DisplayedName);
        Assert.Contains("No expiration", first.DisplayedName); // token has no exp claim
    }

    [Fact]
    public async Task SearchAsync_returns_error_for_invalid_input()
    {
        var app = new JwtDecodeSearchApp();
        string tag = app.GetApplicationInfo().DefaultSearchTags.First().Name;
        var request = new SearchRequest("not-a-jwt", tag, SearchType.SearchAll);

        var results = new List<ISearchResult>();
        await foreach (ISearchResult r in app.SearchAsync(request, CancellationToken.None))
            results.Add(r);

        Assert.Single(results);
        Assert.Contains("Invalid", results[0].DisplayedName);
    }

    [Fact]
    public async Task SearchAsync_returns_no_results_for_unrelated_tag()
    {
        var app = new JwtDecodeSearchApp();
        var request = new SearchRequest(ValidToken, "not-jwt", SearchType.SearchAll);

        bool any = false;
        await foreach (ISearchResult _ in app.SearchAsync(request, CancellationToken.None))
        {
            any = true;
            break;
        }

        Assert.False(any);
    }

    [Fact]
    public async Task SearchAsync_returns_no_results_for_empty_text()
    {
        var app = new JwtDecodeSearchApp();
        string tag = app.GetApplicationInfo().DefaultSearchTags.First().Name;
        var request = new SearchRequest("", tag, SearchType.SearchAll);

        bool any = false;
        await foreach (ISearchResult _ in app.SearchAsync(request, CancellationToken.None))
        {
            any = true;
            break;
        }

        Assert.False(any);
    }

    [Fact]
    public async Task SearchAsync_handles_bearer_prefix()
    {
        var app = new JwtDecodeSearchApp();
        string tag = app.GetApplicationInfo().DefaultSearchTags.First().Name;
        var request = new SearchRequest("Bearer " + ValidToken, tag, SearchType.SearchAll);

        var results = new List<ISearchResult>();
        await foreach (ISearchResult r in app.SearchAsync(request, CancellationToken.None))
            results.Add(r);

        // Should still decode successfully
        Assert.True(results.Count > 1, "Bearer-prefixed token should decode");
        Assert.Contains("HS256", results[0].DisplayedName);
    }

    [Fact]
    public async Task SearchAsync_shows_valid_status_for_future_exp()
    {
        var app = new JwtDecodeSearchApp();
        string tag = app.GetApplicationInfo().DefaultSearchTags.First().Name;
        var request = new SearchRequest(TokenWithExp, tag, SearchType.SearchAll);

        ISearchResult overview = null;
        await foreach (ISearchResult r in app.SearchAsync(request, CancellationToken.None))
        {
            overview = r;
            break;
        }

        Assert.NotNull(overview);
        Assert.Contains("\u2713", overview.DisplayedName); // checkmark
        Assert.Contains("RS256", overview.DisplayedName);
    }

    [Fact]
    public async Task SearchAsync_shows_expired_status_for_past_exp()
    {
        var app = new JwtDecodeSearchApp();
        string tag = app.GetApplicationInfo().DefaultSearchTags.First().Name;
        var request = new SearchRequest(ExpiredToken, tag, SearchType.SearchAll);

        ISearchResult overview = null;
        await foreach (ISearchResult r in app.SearchAsync(request, CancellationToken.None))
        {
            overview = r;
            break;
        }

        Assert.NotNull(overview);
        Assert.Contains("\u2717", overview.DisplayedName); // cross mark
        Assert.Contains("Expired", overview.DisplayedName);
    }

    [Fact]
    public async Task Claim_results_have_copyable_context()
    {
        var app = new JwtDecodeSearchApp();
        string tag = app.GetApplicationInfo().DefaultSearchTags.First().Name;
        var request = new SearchRequest(ValidToken, tag, SearchType.SearchAll);

        var results = new List<ISearchResult>();
        await foreach (ISearchResult r in app.SearchAsync(request, CancellationToken.None))
            results.Add(r);

        // Second result should be "sub" claim
        ISearchResult subClaim = results.FirstOrDefault(r =>
            r.AdditionalInformation != null && r.AdditionalInformation.Contains("sub"));

        Assert.NotNull(subClaim);
        Assert.Equal("1234567890", subClaim.Context);
    }

    [Fact]
    public async Task Full_payload_result_contains_pretty_json()
    {
        var app = new JwtDecodeSearchApp();
        string tag = app.GetApplicationInfo().DefaultSearchTags.First().Name;
        var request = new SearchRequest(ValidToken, tag, SearchType.SearchAll);

        var results = new List<ISearchResult>();
        await foreach (ISearchResult r in app.SearchAsync(request, CancellationToken.None))
            results.Add(r);

        ISearchResult jsonResult = results.FirstOrDefault(r =>
            r.DisplayedName?.Contains("Full Payload") == true);

        Assert.NotNull(jsonResult);
        Assert.Contains("\"sub\"", jsonResult.Context);
        Assert.Contains("\"name\"", jsonResult.Context);
        Assert.Contains("\n", jsonResult.Context); // pretty-printed
    }

    [Fact]
    public async Task Array_claim_values_are_formatted_as_comma_separated()
    {
        var app = new JwtDecodeSearchApp();
        string tag = app.GetApplicationInfo().DefaultSearchTags.First().Name;
        var request = new SearchRequest(TokenWithExp, tag, SearchType.SearchAll);

        var results = new List<ISearchResult>();
        await foreach (ISearchResult r in app.SearchAsync(request, CancellationToken.None))
            results.Add(r);

        ISearchResult rolesClaim = results.FirstOrDefault(r =>
            r.AdditionalInformation != null && r.AdditionalInformation.Contains("roles"));

        Assert.NotNull(rolesClaim);
        Assert.Contains("admin", rolesClaim.Context);
        Assert.Contains("user", rolesClaim.Context);
    }
}

public sealed class JwtDecoderTests
{
    [Fact]
    public void TryDecode_valid_three_part_token()
    {
        const string token =
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ." +
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

        Assert.True(JwtDecoder.TryDecode(token, out JwtToken result));
        Assert.Equal("HS256", result.Algorithm);
        Assert.Equal("JWT", result.TokenType);
        Assert.Equal(3, result.Payload.Count);
        Assert.True(result.Payload.ContainsKey("sub"));
        Assert.True(result.Payload.ContainsKey("name"));
        Assert.True(result.Payload.ContainsKey("iat"));
    }

    [Fact]
    public void TryDecode_strips_bearer_prefix()
    {
        const string token =
            "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0." +
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";

        Assert.True(JwtDecoder.TryDecode(token, out JwtToken result));
        Assert.Equal("HS256", result.Algorithm);
        Assert.False(result.RawToken.StartsWith("Bearer", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not-a-jwt")]
    [InlineData("one.two")]     // two parts but invalid base64
    [InlineData("a.b.c.d")]     // four parts
    public void TryDecode_rejects_invalid_input(string input)
    {
        Assert.False(JwtDecoder.TryDecode(input, out _));
    }

    [Fact]
    public void TryDecode_two_part_token_no_signature()
    {
        // header.payload (no signature)
        const string token =
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0.";

        // This is header.payload. (trailing dot = 3 parts, last empty)
        // Actually split gives ["header","payload",""] which is 3 parts
        bool decoded = JwtDecoder.TryDecode(token, out JwtToken result);
        Assert.True(decoded);
        Assert.Empty(result.Signature);
    }

    [Fact]
    public void GetFriendlyClaimName_known_claim()
    {
        Assert.Equal("Subject", JwtDecoder.GetFriendlyClaimName("sub"));
        Assert.Equal("Issuer", JwtDecoder.GetFriendlyClaimName("iss"));
        Assert.Equal("Expiration", JwtDecoder.GetFriendlyClaimName("exp"));
    }

    [Fact]
    public void GetFriendlyClaimName_unknown_returns_raw()
    {
        Assert.Equal("custom_field", JwtDecoder.GetFriendlyClaimName("custom_field"));
    }

    [Fact]
    public void FormatRelativeTime_future()
    {
        DateTimeOffset future = DateTimeOffset.UtcNow.AddHours(2).AddMinutes(30);
        string result = JwtDecoder.FormatRelativeTime(future);
        Assert.StartsWith("in ", result);
        Assert.Contains("h", result);
    }

    [Fact]
    public void FormatRelativeTime_past()
    {
        DateTimeOffset past = DateTimeOffset.UtcNow.AddDays(-3);
        string result = JwtDecoder.FormatRelativeTime(past);
        Assert.EndsWith("ago", result);
        Assert.Contains("3d", result);
    }

    [Fact]
    public void FormatRelativeTime_just_now()
    {
        DateTimeOffset almostNow = DateTimeOffset.UtcNow.AddSeconds(5);
        string result = JwtDecoder.FormatRelativeTime(almostNow);
        // Within a minute should be "just now" or "in 0m" (depending on exact timing)
        Assert.True(result is "just now" || result.Contains("m"));
    }

    [Fact]
    public void IsExpired_null_when_no_exp()
    {
        JwtDecoder.TryDecode(
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig",
            out JwtToken result);

        Assert.NotNull(result);
        Assert.Null(result.IsExpired);
    }

    [Fact]
    public void IsExpired_true_for_past_exp()
    {
        // exp = 1000000000 (Sep 2001)
        JwtDecoder.TryDecode(
            "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEwMDAwMDAwMDB9.sig",
            out JwtToken result);

        Assert.NotNull(result);
        Assert.True(result.IsExpired);
    }

    [Fact]
    public void IsExpired_false_for_far_future_exp()
    {
        // exp = 9999999999 (year 2286)
        JwtDecoder.TryDecode(
            "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjk5OTk5OTk5OTl9.sig",
            out JwtToken result);

        Assert.NotNull(result);
        Assert.False(result.IsExpired);
    }

    [Fact]
    public void HeaderJson_and_PayloadJson_are_pretty_printed()
    {
        JwtDecoder.TryDecode(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0." +
            "sig",
            out JwtToken result);

        Assert.Contains("\n", result.HeaderJson);
        Assert.Contains("\n", result.PayloadJson);
        Assert.Contains("\"alg\"", result.HeaderJson);
        Assert.Contains("\"sub\"", result.PayloadJson);
    }
}
