using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Blast.API.Search.SearchOperations;
using Blast.Core;
using Blast.Core.Interfaces;
using Blast.Core.Objects;
using Blast.Core.Results;

namespace JwtDecode.Fluent.Plugin;

public sealed class JwtDecodeSearchApp : ISearchApplication
{
    private const string SearchAppName = "JWT Decoder";
    private const string MainTag = "jwt";

    private readonly List<ISearchOperation> _supportedOperations;
    private readonly List<SearchTag> _defaultTags;
    private readonly SearchApplicationInfo _applicationInfo;

    public JwtDecodeSearchApp()
    {
        _supportedOperations = new List<ISearchOperation>
        {
            new CopySearchOperationSelfRun("Copy Value")
        };

        _defaultTags = new List<SearchTag>
        {
            new()
            {
                Name = MainTag,
                Description = "Decode and inspect JWT tokens",
                IconGlyph = "\uE72E"
            }
        };

        _applicationInfo = new SearchApplicationInfo(
            SearchAppName,
            "Decode and inspect JWT tokens \u2014 view header, payload, claims, expiration, and copy values",
            _supportedOperations)
        {
            SearchTagOnly = true,
            MinimumSearchLength = 1,
            MinimumTagSearchLength = 1,
            IsProcessSearchEnabled = false,
            IsProcessSearchOffline = false,
            SearchAllTime = ApplicationSearchTime.Fast,
            ApplicationIconGlyph = "\uE72E",
            DefaultSearchTags = _defaultTags
        };
    }

    public ValueTask LoadSearchApplicationAsync() => ValueTask.CompletedTask;

    public SearchApplicationInfo GetApplicationInfo() => _applicationInfo;

    public async IAsyncEnumerable<ISearchResult> SearchAsync(
        SearchRequest searchRequest,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested || searchRequest.SearchType == SearchType.SearchProcess)
            yield break;

        if (!string.Equals(searchRequest.SearchedTag, MainTag, StringComparison.OrdinalIgnoreCase))
            yield break;

        string text = searchRequest.DisplayedSearchText?.Trim() ?? string.Empty;
        if (text.Length == 0)
            yield break;

        if (!JwtDecoder.TryDecode(text, out JwtToken token))
        {
            yield return CreateErrorResult(
                "Invalid JWT",
                "Not a valid JWT token. Expected: header.payload.signature (base64url-encoded)");
            yield break;
        }

        // 1. Token overview
        yield return CreateOverviewResult(token);
        if (cancellationToken.IsCancellationRequested) yield break;

        // 2. Individual payload claims
        double score = 0.89;
        foreach (KeyValuePair<string, JsonElement> claim in token.Payload)
        {
            if (cancellationToken.IsCancellationRequested) yield break;
            yield return CreateClaimResult(claim.Key, claim.Value, token, score);
            score -= 0.01;
        }

        // 3. Full Payload JSON
        if (cancellationToken.IsCancellationRequested) yield break;
        yield return CreateJsonResult("Full Payload (JSON)", token.PayloadJson, 0.20);

        // 4. Full Header JSON
        if (cancellationToken.IsCancellationRequested) yield break;
        yield return CreateJsonResult("Full Header (JSON)", token.HeaderJson, 0.19);

        // 5. Signature
        if (!string.IsNullOrEmpty(token.Signature))
            yield return CreateSignatureResult(token.Signature);
    }

    public ValueTask<IHandleResult> HandleSearchResult(ISearchResult searchResult) =>
        ValueTask.FromResult<IHandleResult>(new HandleResult(true, false));

    // ── result builders ───────────────────────────────────────────────

    private JwtDecodeSearchResult CreateOverviewResult(JwtToken token)
    {
        string status;
        string iconGlyph;

        if (token.IsExpired == true)
        {
            string ago = JwtDecoder.FormatRelativeTime(token.ExpiresAt!.Value);
            status = $"\u2717 Expired ({ago})";
            iconGlyph = "\uEA39"; // warning
        }
        else if (token.IsExpired == false)
        {
            string until = JwtDecoder.FormatRelativeTime(token.ExpiresAt!.Value);
            status = $"\u2713 Valid ({until})";
            iconGlyph = "\uE73E"; // checkmark
        }
        else
        {
            status = "\u25CB No expiration claim";
            iconGlyph = "\uE946"; // info
        }

        string displayName = $"{status} \u00B7 {token.Algorithm}";

        var info = new List<InformationElement>
        {
            new("Algorithm", token.Algorithm),
            new("Type", token.TokenType),
            new("Claims", token.Payload.Count.ToString()),
        };

        if (token.ExpiresAt.HasValue)
            info.Add(new InformationElement("Expires", $"{token.ExpiresAt.Value:yyyy-MM-dd HH:mm:ss} UTC"));
        if (token.IssuedAt.HasValue)
            info.Add(new InformationElement("Issued", $"{token.IssuedAt.Value:yyyy-MM-dd HH:mm:ss} UTC"));
        if (token.NotBefore.HasValue)
            info.Add(new InformationElement("Not Before", $"{token.NotBefore.Value:yyyy-MM-dd HH:mm:ss} UTC"));

        return new JwtDecodeSearchResult(
            searchAppName: SearchAppName,
            displayedName: displayName,
            additionalInfo: $"{token.TokenType} \u00B7 {token.Payload.Count} claims",
            context: token.RawToken,
            resultType: "Token Overview",
            score: 1.0,
            supportedOperations: _supportedOperations,
            tags: _defaultTags,
            iconGlyph: iconGlyph,
            informationElements: info);
    }

    private JwtDecodeSearchResult CreateClaimResult(
        string claimName, JsonElement value, JwtToken token, double score)
    {
        string friendlyName = JwtDecoder.GetFriendlyClaimName(claimName);
        string formattedValue = JwtDecoder.FormatClaimValue(claimName, value);
        string rawValue = JwtDecoder.GetRawClaimValue(value);

        // Primary line shows value; secondary line shows label
        string displayValue = formattedValue.Length > 120
            ? formattedValue[..120] + "\u2026"
            : formattedValue;

        string label = friendlyName != claimName
            ? $"{claimName} \u00B7 {friendlyName}"
            : claimName;

        string iconGlyph = claimName switch
        {
            "exp" when token.IsExpired == true => "\uEA39",              // warning
            "exp" or "iat" or "nbf" or "auth_time" => "\uE787",         // clock
            "sub" or "name" or "email" or "preferred_username"
                or "given_name" or "family_name" => "\uE77B",           // person
            "iss" or "azp" or "client_id" or "appid" => "\uE968",       // globe
            "aud" => "\uE71B",                                           // target
            "roles" or "role" or "permissions"
                or "scope" or "scp" or "groups" => "\uE8D7",            // shield
            "jti" or "sid" or "nonce" => "\uE8C7",                       // tag
            _ => "\uE946"                                                // info
        };

        return new JwtDecodeSearchResult(
            searchAppName: SearchAppName,
            displayedName: displayValue,
            additionalInfo: label,
            context: rawValue,
            resultType: "JWT Claim",
            score: score,
            supportedOperations: _supportedOperations,
            tags: _defaultTags,
            iconGlyph: iconGlyph,
            informationElements: new List<InformationElement>
            {
                new("Claim", claimName),
                new("Label", friendlyName),
                new("Value", formattedValue),
                new("Raw JSON", value.GetRawText())
            });
    }

    private JwtDecodeSearchResult CreateJsonResult(string title, string json, double score)
    {
        string preview = json.ReplaceLineEndings(" ");
        if (preview.Length > 100)
            preview = preview[..100] + "\u2026";

        return new JwtDecodeSearchResult(
            searchAppName: SearchAppName,
            displayedName: title,
            additionalInfo: preview,
            context: json,
            resultType: "JSON",
            score: score,
            supportedOperations: _supportedOperations,
            tags: _defaultTags,
            iconGlyph: "\uE9D5",
            informationElements: null);
    }

    private JwtDecodeSearchResult CreateSignatureResult(string signature)
    {
        string preview = signature.Length > 50
            ? signature[..50] + "\u2026"
            : signature;

        return new JwtDecodeSearchResult(
            searchAppName: SearchAppName,
            displayedName: "Signature",
            additionalInfo: preview,
            context: signature,
            resultType: "Signature",
            score: 0.10,
            supportedOperations: _supportedOperations,
            tags: _defaultTags,
            iconGlyph: "\uE8D7",
            informationElements: new List<InformationElement>
            {
                new("Base64URL", signature),
                new("Length", $"{signature.Length} chars")
            });
    }

    private JwtDecodeSearchResult CreateErrorResult(string title, string message)
    {
        return new JwtDecodeSearchResult(
            searchAppName: SearchAppName,
            displayedName: title,
            additionalInfo: message,
            context: message,
            resultType: "Error",
            score: 1.0,
            supportedOperations: _supportedOperations,
            tags: _defaultTags,
            iconGlyph: "\uEA39",
            informationElements: null);
    }
}
