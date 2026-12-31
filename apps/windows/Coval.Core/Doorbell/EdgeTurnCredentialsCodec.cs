using System.Text;
using System.Text.Json;

namespace Coval.Core.Doorbell;

public sealed record EdgeIceServer(
    IReadOnlyList<string> Urls,
    string? Username,
    string? Credential)
{
    public override string ToString()
    {
        var redactedUser = Username is null ? "null" : "[REDACTED]";
        var redactedCred = Credential is null ? "null" : "[REDACTED]";
        return $"EdgeIceServer {{ Urls = [{string.Join(", ", Urls)}], Username = {redactedUser}, Credential = {redactedCred} }}";
    }
}

public sealed record EdgeTurnCredentials(
    IReadOnlyList<EdgeIceServer> IceServers,
    int TtlSeconds,
    long IssuedAtMs,
    long ExpiresAtMs)
{
    public bool ShouldRefresh(long nowMs, long refreshMarginMs = EdgeTurnCredentialsCodec.DefaultRefreshMarginMs)
    {
        var ttlMs = (long)TtlSeconds * 1000L;
        var clampedMargin = Math.Clamp(refreshMarginMs, 0L, ttlMs);
        return nowMs >= ExpiresAtMs - clampedMargin;
    }

    public override string ToString() =>
        $"EdgeTurnCredentials {{ IceServerCount = {IceServers.Count}, TtlSeconds = {TtlSeconds}, ExpiresAtMs = {ExpiresAtMs} }}";
}

public static class EdgeTurnCredentialsCodec
{
    public const int MaxPayloadBytes = 8192;
    public const int MaxJsonDepth = 8;
    public const int MaxIceServers = 8;
    public const int MaxUrlsPerServer = 8;
    public const int MaxUrlLength = 256;
    public const int MaxCredentialFieldLength = 512;
    public const int MinTtlSeconds = 60;
    public const int MaxTtlSeconds = 86_400;
    public const int DefaultTtlSeconds = 3600;
    public const long DefaultRefreshMarginMs = 30_000L;

    public static bool IsValidIceUrl(string? url)
    {
        if (string.IsNullOrEmpty(url) || url.Length > MaxUrlLength)
        {
            return false;
        }

        foreach (var ch in url)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch) || ch is '@' or '/' or '#')
            {
                return false;
            }
        }

        var colonIdx = url.IndexOf(':');
        if (colonIdx <= 0 || colonIdx >= url.Length - 1)
        {
            return false;
        }

        var scheme = url[..colonIdx].ToLowerInvariant();
        if (scheme is not ("stun" or "stuns" or "turn" or "turns"))
        {
            return false;
        }

        var remainder = url[(colonIdx + 1)..];
        var hostPart = remainder.Split('?', 2)[0];
        return IsValidHostAndOptionalPort(hostPart);
    }

    public static bool TryParse(
        string json,
        long nowMs,
        out EdgeTurnCredentials? credentials,
        out string? error)
    {
        credentials = null;
        if (string.IsNullOrWhiteSpace(json))
        {
            error = "empty_payload";
            return false;
        }

        var bytes = Encoding.UTF8.GetBytes(json);
        return TryParse(bytes, nowMs, out credentials, out error);
    }

    public static bool TryParse(
        ReadOnlySpan<byte> utf8Json,
        long nowMs,
        out EdgeTurnCredentials? credentials,
        out string? error)
    {
        credentials = null;
        error = null;

        if (nowMs <= 0)
        {
            error = "invalid_timestamp";
            return false;
        }

        if (utf8Json.IsEmpty)
        {
            error = "empty_payload";
            return false;
        }

        if (utf8Json.Length > MaxPayloadBytes)
        {
            error = "payload_too_large";
            return false;
        }

        JsonDocument? doc = null;
        try
        {
            var reader = new Utf8JsonReader(utf8Json, new JsonReaderOptions { MaxDepth = MaxJsonDepth });
            doc = JsonDocument.ParseValue(ref reader);
            if (reader.Read())
            {
                error = "invalid_json";
                return false;
            }

            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                error = "root_not_object";
                return false;
            }

            if (!root.TryGetProperty("iceServers", out var serversProp))
            {
                error = "missing_ice_servers";
                return false;
            }

            var servers = new List<EdgeIceServer>();
            if (serversProp.ValueKind == JsonValueKind.Array)
            {
                var count = serversProp.GetArrayLength();
                if (count == 0 || count > MaxIceServers)
                {
                    error = "ice_servers_out_of_bounds";
                    return false;
                }

                foreach (var entry in serversProp.EnumerateArray())
                {
                    if (!TryParseServer(entry, out var server, out error))
                    {
                        return false;
                    }
                    servers.Add(server!);
                }
            }
            else if (serversProp.ValueKind == JsonValueKind.Object)
            {
                if (!TryParseServer(serversProp, out var server, out error))
                {
                    return false;
                }
                servers.Add(server!);
            }
            else
            {
                error = "invalid_ice_servers_type";
                return false;
            }

            var ttlSeconds = DefaultTtlSeconds;
            if (root.TryGetProperty("ttl", out var ttlProp))
            {
                if (ttlProp.ValueKind != JsonValueKind.Number || !ttlProp.TryGetInt32(out var rawTtl) || rawTtl <= 0)
                {
                    error = "invalid_ttl";
                    return false;
                }
                ttlSeconds = Math.Clamp(rawTtl, MinTtlSeconds, MaxTtlSeconds);
            }

            var ttlMs = (long)ttlSeconds * 1000L;
            if (nowMs > long.MaxValue - ttlMs)
            {
                error = "invalid_timestamp";
                return false;
            }

            credentials = new EdgeTurnCredentials(servers, ttlSeconds, nowMs, nowMs + ttlMs);
            return true;
        }
        catch (JsonException)
        {
            error = "invalid_json";
            return false;
        }
        finally
        {
            doc?.Dispose();
        }
    }

    private static bool IsValidHostAndOptionalPort(string hostPart)
    {
        if (string.IsNullOrEmpty(hostPart))
        {
            return false;
        }

        if (hostPart[0] == '[')
        {
            var closeIdx = hostPart.IndexOf(']');
            if (closeIdx <= 1) return false;
            var ipv6 = hostPart[1..closeIdx];
            foreach (var c in ipv6)
            {
                if (!Uri.IsHexDigit(c) && c != ':' && c != '.') return false;
            }
            if (!ipv6.Contains(':')) return false;
            if (closeIdx == hostPart.Length - 1) return true;
            if (hostPart[closeIdx + 1] != ':') return false;
            return IsValidPort(hostPart[(closeIdx + 2)..]);
        }

        var colonIdx = hostPart.IndexOf(':');
        if (colonIdx < 0)
        {
            return IsValidHostName(hostPart);
        }

        if (colonIdx == 0 || hostPart.IndexOf(':', colonIdx + 1) >= 0)
        {
            return false;
        }

        var host = hostPart[..colonIdx];
        var port = hostPart[(colonIdx + 1)..];
        return IsValidHostName(host) && IsValidPort(port);
    }

    private static bool IsValidHostName(string host)
    {
        if (string.IsNullOrEmpty(host) || host.Contains('[') || host.Contains(']'))
        {
            return false;
        }
        foreach (var c in host)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '.' or '-'))
            {
                return false;
            }
        }
        return !host.StartsWith('.') && !host.EndsWith('.') && !host.Contains("..", StringComparison.Ordinal);
    }

    private static bool IsValidPort(string port)
    {
        if (port.Length is 0 or > 5) return false;
        foreach (var c in port)
        {
            if (!char.IsAsciiDigit(c)) return false;
        }
        return int.TryParse(port, out var num) && num is >= 1 and <= 65535;
    }

    private static bool TryParseServer(JsonElement entry, out EdgeIceServer? server, out string? error)
    {
        server = null;
        error = null;

        if (entry.ValueKind != JsonValueKind.Object)
        {
            error = "ice_server_not_object";
            return false;
        }

        if (!entry.TryGetProperty("urls", out var urlsProp))
        {
            error = "missing_ice_urls";
            return false;
        }

        var urls = new List<string>();
        if (urlsProp.ValueKind == JsonValueKind.String)
        {
            var single = urlsProp.GetString();
            if (!IsValidIceUrl(single))
            {
                error = "invalid_ice_url";
                return false;
            }
            urls.Add(single!);
        }
        else if (urlsProp.ValueKind == JsonValueKind.Array)
        {
            var count = urlsProp.GetArrayLength();
            if (count == 0 || count > MaxUrlsPerServer)
            {
                error = "ice_urls_out_of_bounds";
                return false;
            }

            foreach (var urlEl in urlsProp.EnumerateArray())
            {
                if (urlEl.ValueKind != JsonValueKind.String)
                {
                    error = "invalid_ice_url";
                    return false;
                }
                var url = urlEl.GetString();
                if (!IsValidIceUrl(url))
                {
                    error = "invalid_ice_url";
                    return false;
                }
                urls.Add(url!);
            }
        }
        else
        {
            error = "invalid_ice_urls_type";
            return false;
        }

        if (!TryReadOptionalSecretField(entry, "username", out var username, out error) ||
            !TryReadOptionalSecretField(entry, "credential", out var credential, out error))
        {
            return false;
        }

        var requiresAuth = urls.Any(u =>
            u.StartsWith("turn:", StringComparison.OrdinalIgnoreCase) ||
            u.StartsWith("turns:", StringComparison.OrdinalIgnoreCase));

        if (requiresAuth && (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(credential)))
        {
            error = "missing_turn_credentials";
            return false;
        }

        server = new EdgeIceServer(urls, username, credential);
        return true;
    }

    private static bool TryReadOptionalSecretField(
        JsonElement obj,
        string propertyName,
        out string? value,
        out string? error)
    {
        value = null;
        error = null;

        if (!obj.TryGetProperty(propertyName, out var prop) || prop.ValueKind == JsonValueKind.Null)
        {
            return true;
        }

        if (prop.ValueKind != JsonValueKind.String)
        {
            error = $"invalid_{propertyName}";
            return false;
        }

        var raw = prop.GetString() ?? string.Empty;
        if (raw.Length == 0 || raw.Length > MaxCredentialFieldLength || raw.Any(char.IsControl))
        {
            error = $"invalid_{propertyName}";
            return false;
        }

        value = raw;
        return true;
    }
}
