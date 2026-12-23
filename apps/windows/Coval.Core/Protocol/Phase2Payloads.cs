using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace Coval.Core.Protocol;

public sealed record ClipboardPushPayload(
    [property: JsonPropertyName("text")] string Text,
    [property: JsonPropertyName("sha256")] string Sha256,
    [property: JsonPropertyName("sourceDeviceName")] string SourceDeviceName,
    [property: JsonPropertyName("isSensitive")] bool IsSensitive);

public sealed record VfsListRequestPayload(
    [property: JsonPropertyName("path")] string Path);

public sealed record VfsEntryDto(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("posixPath")] string PosixPath,
    [property: JsonPropertyName("isDirectory")] bool IsDirectory,
    [property: JsonPropertyName("sizeBytes")] long SizeBytes,
    [property: JsonPropertyName("modifiedMs")] long ModifiedMs);

public sealed record VfsListResultPayload(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("error")] string? Error,
    [property: JsonPropertyName("entries")] IReadOnlyList<VfsEntryDto> Entries);

[JsonSourceGenerationOptions(DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(ClipboardPushPayload))]
[JsonSerializable(typeof(VfsListRequestPayload))]
[JsonSerializable(typeof(VfsEntryDto))]
[JsonSerializable(typeof(VfsListResultPayload))]
public sealed partial class Phase2JsonContext : JsonSerializerContext;

public static class ClipboardGuard
{
    public const int MaxInlineTextBytes = 64 * 1024;

    public static string ComputeSha256Hex(string text) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    public static bool IsWithinInlineLimit(string text) =>
        Encoding.UTF8.GetByteCount(text) <= MaxInlineTextBytes;

    public static bool ShouldBlockSensitive(string text, bool platformMarkedSensitive)
    {
        if (platformMarkedSensitive || string.IsNullOrEmpty(text))
        {
            return true;
        }
        // Block private key PEM blocks from ever crossing clipboard sync.
        if (text.Contains("-----BEGIN ", StringComparison.Ordinal) &&
            text.Contains("PRIVATE KEY-----", StringComparison.Ordinal))
        {
            return true;
        }
        return false;
    }

    public static string NormalizeSafePosixPath(string? rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath) || rawPath == "/")
        {
            return "/";
        }
        string cleaned = rawPath.Replace('\\', '/').Trim();
        if (!cleaned.StartsWith('/'))
        {
            cleaned = "/" + cleaned;
        }
        string[] parts = cleaned.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var stack = new List<string>(parts.Length);
        foreach (string part in parts)
        {
            if (part == ".") continue;
            if (part == "..")
            {
                if (stack.Count > 0) stack.RemoveAt(stack.Count - 1);
                continue;
            }
            stack.Add(part);
        }
        return stack.Count == 0 ? "/" : "/" + string.Join('/', stack);
    }
}
