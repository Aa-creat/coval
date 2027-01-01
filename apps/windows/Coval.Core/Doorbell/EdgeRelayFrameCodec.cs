using System.Security.Cryptography;
using System.Text;
using Coval.Core.Security;

namespace Coval.Core.Doorbell;

/// <summary>
/// Zero-reflection E2EE framing and key/room derivation for Cloudflare Edge WSS 443 relay
/// (AES-256-GCM: nonce[12] || tag[16] || ciphertext, AAD = "coval-relay-v5|{roomId}").
/// Extracted out of <c>Coval.App</c> to enforce UI/crypto layering (#115 §4.5, #126).
/// </summary>
public static class EdgeRelayFrameCodec
{
    public const int NonceBytes = 12;
    public const int TagBytes = 16;
    public const int HeaderBytes = NonceBytes + TagBytes;

    /// <summary>
    /// Derives the 32-byte WAN pair key via HKDF-SHA256 using the persisted high-entropy
    /// 32-byte pair secret from <paramref name="trustStore"/>. Returns <c>null</c> if no
    /// pair secret is present (never degrades to a public DeviceId hash).
    /// </summary>
    public static byte[]? TryDerivePairKey32(string localDeviceId, string remoteDeviceId, TrustStore? trustStore)
    {
        if (trustStore is null || !trustStore.TryGetPairSecret(remoteDeviceId, out byte[] secret32))
        {
            return null;
        }
        try
        {
            return DerivePairKey32FromSecret(localDeviceId, remoteDeviceId, secret32);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret32);
        }
    }

    public static byte[] DerivePairKey32FromSecret(string localDeviceId, string remoteDeviceId, ReadOnlySpan<byte> secret32)
    {
        if (secret32.Length != 32)
            throw new ArgumentException("Pair secret must be exactly 32 bytes.", nameof(secret32));
        string a = string.CompareOrdinal(localDeviceId, remoteDeviceId) <= 0 ? localDeviceId : remoteDeviceId;
        string b = string.CompareOrdinal(localDeviceId, remoteDeviceId) <= 0 ? remoteDeviceId : localDeviceId;
        byte[] salt = SHA256.HashData(Encoding.UTF8.GetBytes($"coval-pair-v5|{a}|{b}"));
        byte[] output = new byte[32];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, secret32, output, salt, "coval-wan-key-v5"u8);
        return output;
    }

    public static string DeriveRoomId(ReadOnlySpan<byte> pairKey32)
    {
        if (pairKey32.Length != 32)
            throw new ArgumentException("Pair key must be exactly 32 bytes.", nameof(pairKey32));
        ReadOnlySpan<byte> prefix = "coval-relay-v5"u8;
        Span<byte> combined = stackalloc byte[prefix.Length + 32];
        Span<byte> digest = stackalloc byte[32];
        try
        {
            prefix.CopyTo(combined);
            pairKey32.CopyTo(combined[prefix.Length..]);
            SHA256.HashData(combined, digest);
            return Convert.ToHexStringLower(digest);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(combined);
        }
    }

    public static byte[] EncryptFrame(ReadOnlySpan<byte> key32, string roomId, ReadOnlySpan<byte> plain)
    {
        if (key32.Length != 32)
            throw new ArgumentException("Encryption key must be exactly 32 bytes.", nameof(key32));
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceBytes);
        byte[] tag = new byte[TagBytes];
        byte[] ct = new byte[plain.Length];
        byte[] aad = Encoding.UTF8.GetBytes($"coval-relay-v5|{roomId}");
        using var aes = new AesGcm(key32, TagBytes);
        aes.Encrypt(nonce, plain, ct, tag, aad);
        byte[] outBuf = new byte[HeaderBytes + ct.Length];
        Buffer.BlockCopy(nonce, 0, outBuf, 0, NonceBytes);
        Buffer.BlockCopy(tag, 0, outBuf, NonceBytes, TagBytes);
        Buffer.BlockCopy(ct, 0, outBuf, HeaderBytes, ct.Length);
        return outBuf;
    }

    public static string? TryDecryptFrame(ReadOnlySpan<byte> key32, string roomId, ReadOnlySpan<byte> raw)
    {
        if (key32.Length != 32 || raw.Length < HeaderBytes) return null;
        try
        {
            byte[] aad = Encoding.UTF8.GetBytes($"coval-relay-v5|{roomId}");
            byte[] plain = new byte[raw.Length - HeaderBytes];
            using var aes = new AesGcm(key32, TagBytes);
            aes.Decrypt(raw[..NonceBytes], raw[HeaderBytes..], raw.Slice(NonceBytes, TagBytes), plain, aad);
            return Encoding.UTF8.GetString(plain);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }
}
