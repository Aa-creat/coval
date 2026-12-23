using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;

namespace Coval.Core.Doorbell;

public static class DoorbellCrypto
{
    public const int NonceSize = 12;
    public const int TagSize = 16;
    public const int MaxCiphertextBytes = 512;

    public static byte[] EncryptDoorbell(ReadOnlySpan<byte> pairKey32, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad)
    {
        if (pairKey32.Length != 32)
        {
            throw new ArgumentException("pairKey must be 32 bytes.", nameof(pairKey32));
        }

        byte[] output = new byte[NonceSize + TagSize + plaintext.Length];
        if (output.Length > MaxCiphertextBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(plaintext), "Encrypted doorbell exceeds 512-byte ceiling.");
        }

        Span<byte> nonce = output.AsSpan(0, NonceSize);
        Span<byte> tag = output.AsSpan(NonceSize, TagSize);
        Span<byte> cipher = output.AsSpan(NonceSize + TagSize);
        RandomNumberGenerator.Fill(nonce);

        using var aes = new AesGcm(pairKey32, TagSize);
        aes.Encrypt(nonce, plaintext, cipher, tag, aad);
        return output;
    }

    public static byte[] DecryptDoorbell(ReadOnlySpan<byte> pairKey32, ReadOnlySpan<byte> blob, ReadOnlySpan<byte> aad)
    {
        if (pairKey32.Length != 32)
        {
            throw new ArgumentException("pairKey must be 32 bytes.", nameof(pairKey32));
        }
        if (blob.Length < NonceSize + TagSize || blob.Length > MaxCiphertextBytes)
        {
            throw new CryptographicException("Invalid doorbell ciphertext length.");
        }

        ReadOnlySpan<byte> nonce = blob[..NonceSize];
        ReadOnlySpan<byte> tag = blob[NonceSize..(NonceSize + TagSize)];
        ReadOnlySpan<byte> cipher = blob[(NonceSize + TagSize)..];
        byte[] plaintext = new byte[cipher.Length];

        using var aes = new AesGcm(pairKey32, TagSize);
        aes.Decrypt(nonce, cipher, tag, plaintext, aad);
        return plaintext;
    }

    public static string DeriveRendezvousId(ReadOnlySpan<byte> pairKey32, long timeBucket)
    {
        if (pairKey32.Length != 32)
        {
            throw new ArgumentException("pairKey must be 32 bytes.", nameof(pairKey32));
        }
        byte[] domain = Encoding.ASCII.GetBytes("coval-rv-v5");
        byte[] bucketBytes = Encoding.ASCII.GetBytes(timeBucket.ToString(System.Globalization.CultureInfo.InvariantCulture));
        byte[] buf = new byte[domain.Length + 32 + bucketBytes.Length];
        domain.CopyTo(buf, 0);
        pairKey32.CopyTo(buf.AsSpan(domain.Length, 32));
        bucketBytes.CopyTo(buf.AsSpan(domain.Length + 32));
        return Convert.ToHexStringLower(SHA256.HashData(buf));
    }
}

public sealed class DirectUnifiedPushClient
{
    private readonly HttpClient _http;

    public DirectUnifiedPushClient(HttpClient? httpClient = null)
    {
        _http = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
    }

    /// <summary>
    /// Zero-SSRF direct HTTPS POST from caller device directly to target's UnifiedPush endpoint.
    /// Must only be invoked on explicit user action after LAN + BLE (5s) fallback.
    /// </summary>
    public async Task<bool> SendEncryptedWakeAsync(
        Uri unifiedPushEndpoint,
        ReadOnlyMemory<byte> pairKey32,
        string targetDeviceId,
        string wakeMessage,
        CancellationToken cancellationToken = default)
    {
        if (!string.Equals(unifiedPushEndpoint.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("UnifiedPush endpoint must use HTTPS.", nameof(unifiedPushEndpoint));
        }

        byte[] aad = Encoding.UTF8.GetBytes(targetDeviceId);
        byte[] plain = Encoding.UTF8.GetBytes(wakeMessage);
        byte[] blob = DoorbellCrypto.EncryptDoorbell(pairKey32.Span, plain, aad);

        using var content = new ByteArrayContent(blob);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        using HttpResponseMessage response = await _http.PostAsync(unifiedPushEndpoint, content, cancellationToken).ConfigureAwait(false);
        return response.IsSuccessStatusCode;
    }
}
