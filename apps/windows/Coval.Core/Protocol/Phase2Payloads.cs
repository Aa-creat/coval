using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace Coval.Core.Protocol;

public sealed record ClipboardPushPayload(
    [property: JsonPropertyName("text")] string Text,
    [property: JsonPropertyName("sha256")] string Sha256,
    [property: JsonPropertyName("sourceDeviceName")] string SourceDeviceName,
    [property: JsonPropertyName("isSensitive")] bool IsSensitive,
    [property: JsonPropertyName("imageB64")] string? ImageB64 = null,
    [property: JsonPropertyName("mimeType")] string? MimeType = null,
    [property: JsonPropertyName("historySync")] bool HistorySync = false,
    [property: JsonPropertyName("blobPath")] string? BlobPath = null,
    [property: JsonPropertyName("blobSize")] long BlobSize = 0,
    [property: JsonPropertyName("sourcePeerId")] string? SourcePeerId = null,
    [property: JsonPropertyName("clipSeq")] long ClipSeq = 0);

public sealed record NotificationEventPayload(
    [property: JsonPropertyName("key")] string Key,
    [property: JsonPropertyName("action")] string Action,
    [property: JsonPropertyName("packageName")] string PackageName,
    [property: JsonPropertyName("appName")] string AppName,
    [property: JsonPropertyName("title")] string Title,
    [property: JsonPropertyName("text")] string Text,
    [property: JsonPropertyName("postTimeMs")] long PostTimeMs,
    [property: JsonPropertyName("canReply")] bool CanReply,
    [property: JsonPropertyName("priorityRank")] int PriorityRank = 1,
    [property: JsonPropertyName("isPinned")] bool IsPinned = false,
    [property: JsonPropertyName("isSilent")] bool IsSilent = false);

public sealed record NotificationActionPayload(
    [property: JsonPropertyName("key")] string Key,
    [property: JsonPropertyName("action")] string Action,
    [property: JsonPropertyName("replyText")] string? ReplyText = null);

public sealed record VfsListRequestPayload(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("cursor")] int Cursor = 0,
    [property: JsonPropertyName("limit")] int Limit = 1024);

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
    [property: JsonPropertyName("entries")] IReadOnlyList<VfsEntryDto> Entries,
    [property: JsonPropertyName("nextCursor")] int NextCursor = 0,
    [property: JsonPropertyName("hasMore")] bool HasMore = false);

public sealed record VfsStatRequestPayload(
    [property: JsonPropertyName("path")] string Path);

public sealed record VfsStatResultPayload(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("exists")] bool Exists,
    [property: JsonPropertyName("isDirectory")] bool IsDirectory,
    [property: JsonPropertyName("sizeBytes")] long SizeBytes,
    [property: JsonPropertyName("modifiedMs")] long ModifiedMs,
    [property: JsonPropertyName("error")] string? Error = null,
    [property: JsonPropertyName("totalBytes")] long TotalBytes = 0,
    [property: JsonPropertyName("freeBytes")] long FreeBytes = 0);

public sealed record VfsReadRequestPayload(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("offset")] long Offset,
    [property: JsonPropertyName("length")] int Length);

public sealed record VfsReadResultPayload(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("offset")] long Offset,
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("eof")] bool Eof,
    [property: JsonPropertyName("totalSize")] long TotalSize,
    [property: JsonPropertyName("dataB64")] string? DataB64,
    [property: JsonPropertyName("error")] string? Error);

public sealed record VfsMutateRequestPayload(
    [property: JsonPropertyName("op")] string Op,
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("targetPath")] string? TargetPath = null,
    [property: JsonPropertyName("offset")] long Offset = 0,
    [property: JsonPropertyName("dataB64")] string? DataB64 = null,
    [property: JsonPropertyName("truncate")] bool Truncate = false);

public sealed record VfsMutateResultPayload(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("error")] string? Error,
    [property: JsonPropertyName("changedParent")] string? ChangedParent = null);

[JsonSourceGenerationOptions(DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(ClipboardPushPayload))]
[JsonSerializable(typeof(VfsListRequestPayload))]
[JsonSerializable(typeof(VfsEntryDto))]
[JsonSerializable(typeof(VfsListResultPayload))]
[JsonSerializable(typeof(VfsStatRequestPayload))]
[JsonSerializable(typeof(VfsStatResultPayload))]
[JsonSerializable(typeof(VfsReadRequestPayload))]
[JsonSerializable(typeof(VfsReadResultPayload))]
[JsonSerializable(typeof(VfsMutateRequestPayload))]
[JsonSerializable(typeof(VfsMutateResultPayload))]
[JsonSerializable(typeof(NotificationEventPayload))]
[JsonSerializable(typeof(NotificationActionPayload))]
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
