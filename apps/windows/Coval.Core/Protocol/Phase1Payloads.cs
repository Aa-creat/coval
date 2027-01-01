using System.Text;
using System.Text.Json;
using Coval.Core.Security;

namespace Coval.Core.Protocol;

public sealed record HelloPayload(
    int ProtocolVersion,
    int MinSupportedVersion,
    string DeviceId,
    string BootId,
    ulong ConnSeq,
    int PowerScore,
    CapabilityManifest CapabilityManifest,
    CryptoCapabilities? CryptoCapabilities = null);

public sealed record HelloAckPayload(
    int ProtocolVersion,
    int MinSupportedVersion,
    int EffectiveVersion,
    string DeviceId,
    string BootId,
    ulong ConnSeq,
    int PowerScore,
    CapabilityManifest CapabilityManifest,
    CryptoCapabilities? CryptoCapabilities = null);

public sealed record IdentityRotateAckPayload(
    bool Accepted,
    string? ErrorCode = null,
    string? OldDeviceId = null,
    string? NewDeviceId = null,
    string? NewAlg = null);

public sealed record SasCommitPayload(string CommitHex);

public sealed record SasReplyNoncePayload(string NonceResponderHex);

public sealed record SasRevealPayload(string NonceInitiatorHex);

public sealed record QrAuthPayload(string NonceHex, string HmacTagHex);

public sealed record QrPairUriPayload(
    int V,
    string FpHost,
    string KQrHex,
    string[] Ips,
    int Port,
    long ExpMs);

public sealed record PairingConfirmPayload(string? SasCode);

public sealed record PairingRejectPayload(string Reason);

public sealed record UnpairPayload(string TargetDeviceId, string Reason);

public sealed record DuplicateClosePayload(string Reason);

public sealed record StreamTicketPayload(string TicketHex, int DataPort, long ExpiresMonoMs);

public sealed record ErrorPayload(string Code, string Message);

public sealed record PeerBeaconPayload(
    int V,
    string DeviceId,
    string DeviceName,
    string Platform,
    int ControlPort,
    int PowerScore);

public static class QrPairUriCodec
{
    public const string Prefix = "coval://pair/v5/";

    public static string Encode(QrPairUriPayload payload)
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(payload, CovalJsonContext.Default.QrPairUriPayload);
        string b64Url = Convert.ToBase64String(json)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
        return Prefix + b64Url;
    }

    public static QrPairUriPayload Decode(string uri)
    {
        if (string.IsNullOrWhiteSpace(uri) || !uri.StartsWith(Prefix, StringComparison.Ordinal))
        {
            throw new FormatException("Invalid Coval v5 QR pairing URI prefix.");
        }

        string b64Url = uri[Prefix.Length..].Trim();
        string padded = b64Url.Replace('-', '+').Replace('_', '/');
        int mod = padded.Length % 4;
        if (mod == 2) padded += "==";
        else if (mod == 3) padded += "=";
        else if (mod == 1) throw new FormatException("Corrupt base64url QR payload.");

        byte[] json = Convert.FromBase64String(padded);
        QrPairUriPayload? payload = JsonSerializer.Deserialize(json, CovalJsonContext.Default.QrPairUriPayload);
        if (payload is null || payload.V != 5 || payload.FpHost.Length != 64 || payload.KQrHex.Length != 64)
        {
            throw new FormatException("Invalid Coval v5 QR pairing payload fields.");
        }
        return payload;
    }

    public static JsonElement ToJsonElement<T>(T value, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> typeInfo)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(value, typeInfo);
        using JsonDocument doc = JsonDocument.Parse(bytes);
        return doc.RootElement.Clone();
    }

    public static T FromJsonElement<T>(JsonElement element, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> typeInfo)
    {
        return element.Deserialize(typeInfo)
            ?? throw new InvalidDataException($"Failed to deserialize payload as {typeof(T).Name}.");
    }
}
