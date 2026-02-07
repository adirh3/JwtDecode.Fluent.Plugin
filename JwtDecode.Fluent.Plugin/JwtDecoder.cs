using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;

namespace JwtDecode.Fluent.Plugin;

/// <summary>
/// Decoded JWT token with parsed header, payload, and metadata.
/// </summary>
public sealed class JwtToken
{
    public string RawToken { get; init; } = string.Empty;
    public Dictionary<string, JsonElement> Header { get; init; } = new();
    public Dictionary<string, JsonElement> Payload { get; init; } = new();
    public string Signature { get; init; } = string.Empty;
    public string HeaderJson { get; init; } = string.Empty;
    public string PayloadJson { get; init; } = string.Empty;

    public string Algorithm =>
        Header.TryGetValue("alg", out JsonElement alg) && alg.ValueKind == JsonValueKind.String
            ? alg.GetString() ?? "unknown"
            : "unknown";

    public string TokenType =>
        Header.TryGetValue("typ", out JsonElement typ) && typ.ValueKind == JsonValueKind.String
            ? typ.GetString() ?? "JWT"
            : "JWT";

    public DateTimeOffset? ExpiresAt => GetDateClaim("exp");
    public DateTimeOffset? IssuedAt => GetDateClaim("iat");
    public DateTimeOffset? NotBefore => GetDateClaim("nbf");

    /// <summary>
    /// Returns true if expired, false if valid, null if no exp claim.
    /// </summary>
    public bool? IsExpired => ExpiresAt.HasValue ? ExpiresAt.Value < DateTimeOffset.UtcNow : null;

    private DateTimeOffset? GetDateClaim(string claimName)
    {
        if (!Payload.TryGetValue(claimName, out JsonElement value))
            return null;

        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out long epoch))
            return DateTimeOffset.FromUnixTimeSeconds(epoch);

        return null;
    }
}

/// <summary>
/// Stateless JWT decoder — base64url-decodes header and payload, no signature verification.
/// </summary>
public static class JwtDecoder
{
    private static readonly JsonSerializerOptions PrettyJson = new() { WriteIndented = true };

    private static readonly Dictionary<string, string> KnownClaims = new(StringComparer.OrdinalIgnoreCase)
    {
        ["sub"] = "Subject",
        ["iss"] = "Issuer",
        ["aud"] = "Audience",
        ["exp"] = "Expiration",
        ["iat"] = "Issued At",
        ["nbf"] = "Not Before",
        ["jti"] = "JWT ID",
        ["name"] = "Name",
        ["email"] = "Email",
        ["email_verified"] = "Email Verified",
        ["given_name"] = "Given Name",
        ["family_name"] = "Family Name",
        ["preferred_username"] = "Username",
        ["picture"] = "Picture URL",
        ["locale"] = "Locale",
        ["zoneinfo"] = "Time Zone",
        ["updated_at"] = "Updated At",
        ["auth_time"] = "Auth Time",
        ["nonce"] = "Nonce",
        ["at_hash"] = "Access Token Hash",
        ["c_hash"] = "Code Hash",
        ["acr"] = "Auth Context Class",
        ["amr"] = "Auth Methods",
        ["azp"] = "Authorized Party",
        ["sid"] = "Session ID",
        ["roles"] = "Roles",
        ["role"] = "Role",
        ["scope"] = "Scope",
        ["scp"] = "Scope",
        ["permissions"] = "Permissions",
        ["groups"] = "Groups",
        ["tid"] = "Tenant ID",
        ["oid"] = "Object ID",
        ["appid"] = "Application ID",
        ["client_id"] = "Client ID",
        ["typ"] = "Token Type",
        ["ver"] = "Version",
    };

    /// <summary>
    /// Attempt to decode a JWT string (optionally prefixed with "Bearer ").
    /// </summary>
    public static bool TryDecode(string input, out JwtToken result)
    {
        result = null;
        if (string.IsNullOrWhiteSpace(input))
            return false;

        string token = input.Trim();

        // Strip "Bearer " prefix
        if (token.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            token = token[7..].Trim();

        string[] parts = token.Split('.');
        if (parts.Length is < 2 or > 3)
            return false;

        if (string.IsNullOrEmpty(parts[0]) || string.IsNullOrEmpty(parts[1]))
            return false;

        try
        {
            string headerRaw = Base64UrlDecode(parts[0]);
            string payloadRaw = Base64UrlDecode(parts[1]);

            var header = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(headerRaw);
            var payload = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(payloadRaw);

            if (header == null || payload == null)
                return false;

            result = new JwtToken
            {
                RawToken = token,
                Header = header,
                Payload = payload,
                Signature = parts.Length == 3 ? parts[2] : string.Empty,
                HeaderJson = JsonSerializer.Serialize(header, PrettyJson),
                PayloadJson = JsonSerializer.Serialize(payload, PrettyJson)
            };
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Returns a human-friendly name for well-known JWT claims, or the raw claim name if unknown.
    /// </summary>
    public static string GetFriendlyClaimName(string claimName) =>
        KnownClaims.TryGetValue(claimName, out string friendly) ? friendly : claimName;

    /// <summary>
    /// Format a claim value for display, with special handling for dates, arrays and objects.
    /// </summary>
    public static string FormatClaimValue(string claimName, JsonElement value)
    {
        // Date claims → human-readable timestamp + relative offset
        if (claimName is "exp" or "iat" or "nbf" or "auth_time" or "updated_at")
        {
            if (value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out long epoch))
            {
                DateTimeOffset dt = DateTimeOffset.FromUnixTimeSeconds(epoch);
                string relative = FormatRelativeTime(dt);
                return $"{dt:yyyy-MM-dd HH:mm:ss} UTC ({relative})";
            }
        }

        if (value.ValueKind == JsonValueKind.Array)
        {
            var items = new List<string>();
            foreach (JsonElement item in value.EnumerateArray())
                items.Add(item.ValueKind == JsonValueKind.String ? item.GetString()! : item.GetRawText());
            return string.Join(", ", items);
        }

        if (value.ValueKind == JsonValueKind.Object)
            return JsonSerializer.Serialize(value, PrettyJson);

        if (value.ValueKind == JsonValueKind.String)
            return value.GetString() ?? string.Empty;

        return value.GetRawText();
    }

    /// <summary>
    /// Return a plain-text copy-friendly representation of a claim value.
    /// </summary>
    public static string GetRawClaimValue(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.String)
            return value.GetString() ?? string.Empty;

        if (value.ValueKind == JsonValueKind.Array)
        {
            var items = new List<string>();
            foreach (JsonElement item in value.EnumerateArray())
                items.Add(item.ValueKind == JsonValueKind.String ? item.GetString()! : item.GetRawText());
            return string.Join(", ", items);
        }

        return value.GetRawText();
    }

    /// <summary>
    /// Format a point in time relative to now, e.g. "in 2h 30m" or "3d ago".
    /// </summary>
    public static string FormatRelativeTime(DateTimeOffset target)
    {
        TimeSpan diff = target - DateTimeOffset.UtcNow;
        bool isFuture = diff > TimeSpan.Zero;
        TimeSpan abs = diff.Duration();

        string formatted;
        if (abs.TotalDays >= 365)
        {
            int years = (int)(abs.TotalDays / 365);
            int remainingDays = abs.Days % 365;
            formatted = remainingDays > 0 ? $"{years}y {remainingDays}d" : $"{years}y";
        }
        else if (abs.TotalDays >= 1)
        {
            formatted = abs.Hours > 0 ? $"{abs.Days}d {abs.Hours}h" : $"{abs.Days}d";
        }
        else if (abs.TotalHours >= 1)
        {
            formatted = abs.Minutes > 0 ? $"{(int)abs.TotalHours}h {abs.Minutes}m" : $"{(int)abs.TotalHours}h";
        }
        else if (abs.TotalMinutes >= 1)
        {
            formatted = $"{(int)abs.TotalMinutes}m";
        }
        else
        {
            return "just now";
        }

        return isFuture ? $"in {formatted}" : $"{formatted} ago";
    }

    // ── helpers ────────────────────────────────────────────────────────

    private static string Base64UrlDecode(string input)
    {
        string padded = input.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }

        return Encoding.UTF8.GetString(Convert.FromBase64String(padded));
    }
}
