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
    [property: JsonPropertyName("seq")] long Seq = 0,
    [property: JsonPropertyName("coordSpace")] string? CoordSpace = null);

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

public static class ImeKeyMap
{
    public const int VkShift = 0x10, VkControl = 0x11, VkMenu = 0x12;
    public const int VkLWin = 0x5B, VkRWin = 0x5C, VkProcessKey = 0xE5;
    public const int VkLShift = 0xA0, VkRShift = 0xA1, VkLControl = 0xA2, VkRControl = 0xA3, VkLMenu = 0xA4, VkRMenu = 0xA5;

    public static bool IsImePassThroughVk(int vk) =>
        vk is VkShift or VkLShift or VkRShift or VkControl or VkLControl or VkRControl
            or VkMenu or VkLMenu or VkRMenu or VkLWin or VkRWin or VkProcessKey;

    public static bool TryMapLogicalKeyToVk(string? key, out int vk, out bool impliedCtrl)
    {
        impliedCtrl = false;
        vk = 0;
        if (string.IsNullOrWhiteSpace(key)) return false;
        switch (key.Trim().ToLowerInvariant())
        {
            case "backspace": vk = 0x08; return true;
            case "tab": vk = 0x09; return true;
            case "enter": case "return": vk = 0x0D; return true;
            case "esc": case "escape": vk = 0x1B; return true;
            case "page_up": case "pageup": vk = 0x21; return true;
            case "page_down": case "pagedown": vk = 0x22; return true;
            case "end": vk = 0x23; return true;
            case "home": vk = 0x24; return true;
            case "left": case "arrowleft": vk = 0x25; return true;
            case "up": case "arrowup": vk = 0x26; return true;
            case "right": case "arrowright": vk = 0x27; return true;
            case "down": case "arrowdown": vk = 0x28; return true;
            case "delete": case "del": vk = 0x2E; return true;
            case "select_all": case "selectall": vk = 'A'; impliedCtrl = true; return true;
            case "copy": vk = 'C'; impliedCtrl = true; return true;
            case "cut": vk = 'X'; impliedCtrl = true; return true;
            case "paste": vk = 'V'; impliedCtrl = true; return true;
            case "undo": vk = 'Z'; impliedCtrl = true; return true;
            case "redo": vk = 'Y'; impliedCtrl = true; return true;
            default: return false;
        }
    }
}
