using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Coval.Platform.Windows;

/// <summary>
/// Windows DPAPI credential protector with optional entropy binding, legacy no-entropy
/// read fallback for seamless migration, and atomic CVDP1 framing for edge-client.pfx.
/// PublishTrimmed-safe (LibraryImport only, zero reflection).
/// </summary>
public static partial class WindowsEdgeCredentialProtector
{
    private const uint CryptProtectUiForbidden = 0x1;
    private static readonly byte[] DpapiMagic = "CVDP1"u8.ToArray();

    public static readonly byte[] TokenEntropy = "coval-edge-settings-v5"u8.ToArray();
    public static readonly byte[] PfxEntropy = "coval-edge-pfx-v5"u8.ToArray();

    public static string ProtectString(string plain, byte[]? entropy = null)
    {
        if (string.IsNullOrEmpty(plain)) return string.Empty;
        byte[] raw = Encoding.UTF8.GetBytes(plain);
        try
        {
            byte[] cipher = ProtectBytes(raw, entropy ?? TokenEntropy);
            return cipher.Length == 0 ? string.Empty : Convert.ToBase64String(cipher);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
        }
    }

    public static bool TryUnprotectString(
        string b64,
        out string plain,
        out bool usedLegacyNoEntropy,
        byte[]? entropy = null)
    {
        plain = string.Empty;
        usedLegacyNoEntropy = false;
        if (string.IsNullOrWhiteSpace(b64)) return false;
        try
        {
            byte[] cipher = Convert.FromBase64String(b64);
            if (!TryUnprotectBytes(cipher, out byte[] raw, out usedLegacyNoEntropy, entropy ?? TokenEntropy))
                return false;
            try
            {
                plain = Encoding.UTF8.GetString(raw);
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(raw);
            }
        }
        catch
        {
            return false;
        }
    }

    public static unsafe byte[] ProtectBytes(byte[] plain, byte[]? entropy = null)
    {
        if (plain.Length == 0) return [];
        fixed (byte* pIn = plain)
        fixed (byte* pEnt = entropy)
        {
            var inBlob = new DATA_BLOB { cbData = (uint)plain.Length, pbData = (nint)pIn };
            DATA_BLOB entBlob = entropy is { Length: > 0 }
                ? new DATA_BLOB { cbData = (uint)entropy.Length, pbData = (nint)pEnt }
                : default;
            nint pEntBlob = entropy is { Length: > 0 } ? (nint)(&entBlob) : nint.Zero;
            if (!CryptProtectData(in inBlob, "CovalSecret", pEntBlob, nint.Zero, nint.Zero, CryptProtectUiForbidden, out DATA_BLOB outBlob))
                return [];
            try
            {
                byte[] cipher = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, cipher, 0, cipher.Length);
                return cipher;
            }
            finally { _ = LocalFree(outBlob.pbData); }
        }
    }

    public static bool TryUnprotectBytes(
        byte[] cipher,
        out byte[] plain,
        out bool usedLegacyNoEntropy,
        byte[]? entropy = null)
    {
        usedLegacyNoEntropy = false;
        if (entropy is { Length: > 0 })
        {
            if (TryUnprotectCore(cipher, entropy, out plain))
                return true;
            if (TryUnprotectCore(cipher, null, out plain))
            {
                usedLegacyNoEntropy = true;
                return true;
            }
            return false;
        }
        return TryUnprotectCore(cipher, null, out plain);
    }

    /// <summary>
    /// Loads edge-client.pfx/p12 bytes. Plaintext PFX files are automatically migrated
    /// in-place to CVDP1 (entropy-bound DPAPI). Corrupted CVDP1 files fail closed without
    /// overwriting the file on disk.
    /// </summary>
    public static byte[] LoadOrMigratePfxBytes(string pfxPath)
    {
        byte[] raw = File.ReadAllBytes(pfxPath);
        if (raw.Length == 0)
            throw new InvalidOperationException($"Client certificate file '{Path.GetFileName(pfxPath)}' is empty.");

        if (HasCvdp1Header(raw))
        {
            byte[] cipher = raw[DpapiMagic.Length..];
            if (!TryUnprotectBytes(cipher, out byte[] plain, out bool usedLegacyNoEntropy, PfxEntropy))
                throw new InvalidOperationException(
                    $"Failed to decrypt CVDP1 client certificate '{Path.GetFileName(pfxPath)}'; refusing to overwrite.");
            if (usedLegacyNoEntropy)
            {
                TryWriteCvdp1Atomic(pfxPath, plain);
            }
            return plain;
        }

        // Legacy plaintext PFX: migrate atomically to entropy-bound CVDP1.
        TryWriteCvdp1Atomic(pfxPath, raw);
        return raw;
    }

    public static bool HasCvdp1Header(ReadOnlySpan<byte> data) =>
        data.Length >= DpapiMagic.Length && data[..DpapiMagic.Length].SequenceEqual(DpapiMagic);

    private static void TryWriteCvdp1Atomic(string path, byte[] plain)
    {
        byte[] cipher = ProtectBytes(plain, PfxEntropy);
        if (cipher.Length == 0) return;
        byte[] framed = new byte[DpapiMagic.Length + cipher.Length];
        Buffer.BlockCopy(DpapiMagic, 0, framed, 0, DpapiMagic.Length);
        Buffer.BlockCopy(cipher, 0, framed, DpapiMagic.Length, cipher.Length);
        string tmp = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllBytes(tmp, framed);
            File.Move(tmp, path, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
        }
    }

    private static unsafe bool TryUnprotectCore(byte[] cipher, byte[]? entropy, out byte[] plain)
    {
        plain = [];
        if (cipher.Length == 0) return false;
        fixed (byte* pIn = cipher)
        fixed (byte* pEnt = entropy)
        {
            var inBlob = new DATA_BLOB { cbData = (uint)cipher.Length, pbData = (nint)pIn };
            DATA_BLOB entBlob = entropy is { Length: > 0 }
                ? new DATA_BLOB { cbData = (uint)entropy.Length, pbData = (nint)pEnt }
                : default;
            nint pEntBlob = entropy is { Length: > 0 } ? (nint)(&entBlob) : nint.Zero;
            if (!CryptUnprotectData(in inBlob, nint.Zero, pEntBlob, nint.Zero, nint.Zero, CryptProtectUiForbidden, out DATA_BLOB outBlob))
                return false;
            try
            {
                plain = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, plain, 0, plain.Length);
                return true;
            }
            finally { _ = LocalFree(outBlob.pbData); }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB { public uint cbData; public nint pbData; }

    [LibraryImport("crypt32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptProtectData(
        in DATA_BLOB pDataIn,
        string? szDataDescr,
        nint pOptionalEntropy,
        nint pvReserved,
        nint pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [LibraryImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptUnprotectData(
        in DATA_BLOB pDataIn,
        nint ppszDataDescr,
        nint pOptionalEntropy,
        nint pvReserved,
        nint pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [LibraryImport("kernel32.dll")]
    private static partial nint LocalFree(nint hMem);
}
