using System.Text.Json;
using System.Text.Json.Serialization;

namespace Coval.Core.Protocol;

public sealed record ControlEnvelope(
    int V,
    string Id,
    string? ReplyTo,
    long MonoMs,
    string Type,
    JsonElement Payload);

public sealed record FeatureFlags(
    bool CloudFilesVfs,
    bool Thumbnails,
    bool ClipboardAutoPush,
    bool NotificationsInlineReply,
    bool SctpScreenCast,
    bool VirtualWebcam,
    bool Tier2MultiWindow);

public sealed record CapabilityManifest(
    string DeviceId,
    string DeviceName,
    string Platform,
    int ProtocolVersion,
    int ActiveTier,
    int PowerScore,
    FeatureFlags Features);

public sealed record DiagnosticEvent(
    long Seq,
    long MonoMs,
    string Level,
    string Subsystem,
    string Event,
    string? PeerIdPrefix,
    string? ErrorCode,
    Dictionary<string, string> Details);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(ControlEnvelope))]
[JsonSerializable(typeof(CapabilityManifest))]
[JsonSerializable(typeof(DiagnosticEvent))]
public partial class CovalJsonContext : JsonSerializerContext;
