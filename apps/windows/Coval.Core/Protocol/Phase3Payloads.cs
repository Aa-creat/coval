using System.Text.Json.Serialization;

namespace Coval.Core.Protocol;

public sealed record RtcSignalPayload(
    [property: JsonPropertyName("sessionId")] string SessionId,
    [property: JsonPropertyName("kind")] string Kind, // offer | answer | candidate | pli | stop | telemetry | vcam_start | vcam_resp | vcam_switch_facing | vcam_stop
    [property: JsonPropertyName("sdp")] string? Sdp = null,
    [property: JsonPropertyName("candidate")] string? Candidate = null,
    [property: JsonPropertyName("mid")] string? Mid = null,
    [property: JsonPropertyName("windowId")] string? WindowId = null,
    [property: JsonPropertyName("streamEpoch")] int? StreamEpoch = null,
    [property: JsonPropertyName("srttMs")] double? SrttMs = null,
    [property: JsonPropertyName("bitrateBps")] int? BitrateBps = null,
    [property: JsonPropertyName("accepted")] bool? Accepted = null,
    [property: JsonPropertyName("error")] string? Error = null,
    [property: JsonPropertyName("useFront")] bool? UseFront = null);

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

public sealed record ImeCommitPayload(
    [property: JsonPropertyName("castSessionId")] string CastSessionId,
    [property: JsonPropertyName("inputSeq")] long InputSeq,
    [property: JsonPropertyName("text")] string Text);

public sealed record ImeKeyPayload(
    [property: JsonPropertyName("castSessionId")] string CastSessionId,
    [property: JsonPropertyName("inputSeq")] long InputSeq,
    [property: JsonPropertyName("key")] string Key,
    [property: JsonPropertyName("mods")] IReadOnlyList<string>? Mods = null);

public sealed record ImeActionPayload(
    [property: JsonPropertyName("castSessionId")] string CastSessionId,
    [property: JsonPropertyName("inputSeq")] long InputSeq,
    [property: JsonPropertyName("action")] string Action,
    [property: JsonPropertyName("waitClipSeq")] long WaitClipSeq = 0);

public sealed record ImeStatePayload(
    [property: JsonPropertyName("focused")] bool Focused,
    [property: JsonPropertyName("inputSensitive")] bool InputSensitive = false,
    [property: JsonPropertyName("isDefaultIme")] bool IsDefaultIme = false,
    [property: JsonPropertyName("hideSoftInput")] bool HideSoftInput = false,
    [property: JsonPropertyName("inputType")] int InputType = 0,
    [property: JsonPropertyName("imeOptions")] int ImeOptions = 0);

public sealed record ImeResetPayload(
    [property: JsonPropertyName("castSessionId")] string CastSessionId,
    [property: JsonPropertyName("reason")] string Reason);

public sealed record ClipboardAckPayload(
    [property: JsonPropertyName("sourcePeerId")] string SourcePeerId,
    [property: JsonPropertyName("clipSeq")] long ClipSeq,
    [property: JsonPropertyName("applied")] bool Applied);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(RtcSignalPayload))]
[JsonSerializable(typeof(InputEventPayload))]
[JsonSerializable(typeof(ImeCommitPayload))]
[JsonSerializable(typeof(ImeKeyPayload))]
[JsonSerializable(typeof(ImeActionPayload))]
[JsonSerializable(typeof(ImeStatePayload))]
[JsonSerializable(typeof(ImeResetPayload))]
[JsonSerializable(typeof(ClipboardAckPayload))]
public sealed partial class Phase3JsonContext : JsonSerializerContext;
