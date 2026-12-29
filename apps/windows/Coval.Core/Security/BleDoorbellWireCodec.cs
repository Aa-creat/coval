using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Coval.Core.Security;

/// <summary>
/// Cross-platform wire codec for Phase 1 BLE GATT Doorbell wake/P2P request frames
/// and AES-256-GCM encrypted P2P credential responses (matches Android BleDoorbellController).
/// Frame layout: [4B magic][8B senderDeviceIdPrefix][8B BE epochSec][16B HMAC-SHA256 tag] = 36 bytes.
/// </summary>
public static class BleDoorbellWireCodec
{
    public const int MinFrameLength = 36;
    public const int DefaultTimestampWindowSec = 60;
    private const int GcmNonceSize = 12;
    private const int GcmTagSize = 16;

    public static readonly byte[] WakeMagic = [(byte)'C', (byte)'V', (byte)'5', (byte)'W'];
    public static readonly byte[] P2pReqMagic = [(byte)'P', (byte)'2', (byte)'P', (byte)'!'];
    private static readonly byte[] P2pCredAad = Encoding.UTF8.GetBytes("coval-ble-p2p-v5");

    public static byte[] BuildSignedWakeFrame(
        ReadOnlySpan<byte> magic4,
        string localDeviceIdHex,
        ReadOnlySpan<byte> pairKey32,
        long epochSec)
    {
        if (magic4.Length != 4) throw new ArgumentException("Magic must be 4 bytes.", nameof(magic4));
        if (pairKey32.Length != 32) throw new ArgumentException("Pair key must be 32 bytes.", nameof(pairKey32));
        if (string.IsNullOrWhiteSpace(localDeviceIdHex) || localDeviceIdHex.Length < 16)
            throw new ArgumentException("Local device ID must contain at least 16 hex chars.", nameof(localDeviceIdHex));

        byte[] prefix8 = Convert.FromHexString(localDeviceIdHex.AsSpan(0, 16));
        byte[] frame = new byte[MinFrameLength];
        magic4.CopyTo(frame.AsSpan(0, 4));
        prefix8.CopyTo(frame.AsSpan(4, 8));
        BinaryPrimitives.WriteInt64BigEndian(frame.AsSpan(12, 8), epochSec);

        Span<byte> fullMac = stackalloc byte[32];
        HMACSHA256.HashData(pairKey32, frame.AsSpan(0, 20), fullMac);
        fullMac[..16].CopyTo(frame.AsSpan(20, 16));
        return frame;
    }

    public static bool VerifySignedWakeFrame(
        ReadOnlySpan<byte> frame,
        ReadOnlySpan<byte> pairKey32,
        long nowEpochSec,
        out string peerIdPrefixHex,
        out long epochSec,
        long maxSkewSec = DefaultTimestampWindowSec)
    {
        peerIdPrefixHex = string.Empty;
        epochSec = 0;
        if (frame.Length < MinFrameLength || pairKey32.Length != 32) return false;

        epochSec = BinaryPrimitives.ReadInt64BigEndian(frame.Slice(12, 8));
        if (Math.Abs(nowEpochSec - epochSec) > maxSkewSec) return false;

        Span<byte> expectedMac = stackalloc byte[32];
        HMACSHA256.HashData(pairKey32, frame[..^16], expectedMac);
        if (!CryptographicOperations.FixedTimeEquals(expectedMac[..16], frame[^16..])) return false;

        peerIdPrefixHex = Convert.ToHexStringLower(frame.Slice(4, 8));
        return true;
    }

    public static bool TryDecryptP2pCredentials(
        ReadOnlySpan<byte> pairKey32,
        ReadOnlySpan<byte> payload,
        out byte[] plaintext)
    {
        plaintext = [];
        if (pairKey32.Length != 32 || payload.Length <= GcmNonceSize + GcmTagSize) return false;

        ReadOnlySpan<byte> nonce = payload.Slice(0, GcmNonceSize);
        int cipherLen = payload.Length - GcmNonceSize - GcmTagSize;
        ReadOnlySpan<byte> ciphertext = payload.Slice(GcmNonceSize, cipherLen);
        ReadOnlySpan<byte> tag = payload.Slice(GcmNonceSize + cipherLen, GcmTagSize);
        byte[] output = new byte[cipherLen];
        try
        {
            using var aes = new AesGcm(pairKey32, GcmTagSize);
            aes.Decrypt(nonce, ciphertext, tag, output, P2pCredAad);
            plaintext = output;
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
