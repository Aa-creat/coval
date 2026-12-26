using System.Text.Json.Serialization;

namespace Coval.Core.Protocol;

public sealed record RtcSignalPayload(
    [property: JsonPropertyName("sessionId")] string SessionId,
    [property: JsonPropertyName("kind")] string Kind, // offer | answer | candidate | pli | stop | telemetry
    [property: JsonPropertyName("sdp")] string? Sdp = null,
    [property: JsonPropertyName("candidate")] string? Candidate = null,
    [property: JsonPropertyName("mid")] string? Mid = null,
    [property: JsonPropertyName("windowId")] string? WindowId = null,
    [property: JsonPropertyName("streamEpoch")] int? StreamEpoch = null,
    [property: JsonPropertyName("srttMs")] double? SrttMs = null,
    [property: JsonPropertyName("bitrateBps")] int? BitrateBps = null);

public sealed record InputEventPayload(
    [property: JsonPropertyName("kind")] string Kind, // key_down | key_up | mouse_move | mouse_btn | wheel | heartbeat | release_all
    [property: JsonPropertyName("windowId")] string? WindowId = null,
    [property: JsonPropertyName("code")] int Code = 0,
    [property: JsonPropertyName("down")] bool Down = false,
    [property: JsonPropertyName("x")] float X = 0f,
    [property: JsonPropertyName("y")] float Y = 0f,
    [property: JsonPropertyName("dx")] float Dx = 0f,
    [property: JsonPropertyName("dy")] float Dy = 0f,
    [property: JsonPropertyName("seq")] long Seq = 0);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(RtcSignalPayload))]
[JsonSerializable(typeof(InputEventPayload))]
public sealed partial class Phase3JsonContext : JsonSerializerContext;
