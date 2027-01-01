using System.Text.Json;
using System.Text.Json.Serialization;
using Coval.Core.Security;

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
[JsonSerializable(typeof(CryptoCapabilities))]
[JsonSerializable(typeof(DiagnosticEvent))]
[JsonSerializable(typeof(HelloPayload))]
[JsonSerializable(typeof(HelloAckPayload))]
[JsonSerializable(typeof(IdentityRotationPayload))]
[JsonSerializable(typeof(IdentityRotateAckPayload))]
[JsonSerializable(typeof(SasCommitPayload))]
[JsonSerializable(typeof(SasReplyNoncePayload))]
[JsonSerializable(typeof(SasRevealPayload))]
[JsonSerializable(typeof(QrAuthPayload))]
[JsonSerializable(typeof(QrPairUriPayload))]
[JsonSerializable(typeof(PairingConfirmPayload))]
[JsonSerializable(typeof(PairingRejectPayload))]
[JsonSerializable(typeof(UnpairPayload))]
[JsonSerializable(typeof(DuplicateClosePayload))]
[JsonSerializable(typeof(StreamTicketPayload))]
[JsonSerializable(typeof(ErrorPayload))]
[JsonSerializable(typeof(PeerBeaconPayload))]
public partial class CovalJsonContext : JsonSerializerContext;
