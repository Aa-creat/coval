using System.Text.Json;
using Coval.Core.Protocol;

namespace Coval.Core.Security;

public enum WanInboundControlAction
{
    DropUntrusted,
    HandlePing,
    IgnorePong,
    HandleRemoteUnpair,
    HandleRemoteDisconnect,
    ForwardToSynergy,
}

/// <summary>
/// Pure classification and envelope builder for WAN (WebRTC P2P &amp; WSS Relay) session control frames.
/// Ensures untrusted peers fail closed and inbound unpair/disconnect frames are never silently dropped.
/// </summary>
public static class WanSessionControlPolicy
{
    public static WanInboundControlAction ClassifyInboundEnvelope(string? envelopeType, bool isPeerTrusted)
    {
        if (!isPeerTrusted)
        {
            return WanInboundControlAction.DropUntrusted;
        }
        return envelopeType switch
        {
            "ping" => WanInboundControlAction.HandlePing,
            "pong" => WanInboundControlAction.IgnorePong,
            "unpair" => WanInboundControlAction.HandleRemoteUnpair,
            "disconnect" => WanInboundControlAction.HandleRemoteDisconnect,
            _ => WanInboundControlAction.ForwardToSynergy,
        };
    }

    public static ControlEnvelope BuildPeerControlEnvelope(string frameType, string reason, long monoMs)
    {
        string safeType = string.IsNullOrWhiteSpace(frameType) ? "disconnect" : frameType.Trim();
        string safeReason = string.IsNullOrWhiteSpace(reason) ? "user_disconnect" : reason.Trim();
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("reason", safeReason);
            writer.WriteEndObject();
        }
        using JsonDocument doc = JsonDocument.Parse(buffer.ToArray());
        return new ControlEnvelope(
            V: 5,
            Id: $"wan-{safeType}-{monoMs}",
            ReplyTo: null,
            MonoMs: monoMs,
            Type: safeType,
            Payload: doc.RootElement.Clone());
    }
}
