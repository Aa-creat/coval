using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Coval.Core.Security;
using Coval.Platform.Windows;

namespace Coval.App;

/// <summary>
/// CNG non-exportable key storage for Windows mTLS identity private key,
/// plus DPAPI-protected persistent storage for trusted peers and revocation list.
/// </summary>
internal static class AppIdentityStorage
{
    private static readonly byte[] DpapiMagic = "CVDP1"u8.ToArray();
    private static readonly object StoreLock = new();
    private static bool _trustStoreDecryptFailed;
    private static bool _revokedStoreReadFailed;

    public static DeviceIdentity LoadOrCreatePersistentIdentity(string dataDir) =>
        WindowsCngIdentityStore.LoadOrCreatePersistentIdentity(dataDir, Environment.MachineName);

    public static void LoadTrustStore(string dataDir, TrustStore trustStore)
    {
        lock (StoreLock)
        {
            string revokedPath = Path.Combine(dataDir, "revoked-store.txt");
            if (File.Exists(revokedPath))
            {
                if (TryReadProtectedOrLegacyText(revokedPath, out string revokedText, out bool revokedWasLegacy))
                {
                    _revokedStoreReadFailed = false;
                    trustStore.LoadRevoked(TrustStoreCodec.DeserializeRevoked(revokedText));
                    if (revokedWasLegacy)
                        TryMigrateLegacyToDpapi(revokedPath, revokedText);
                }
                else
                {
                    _revokedStoreReadFailed = true;
                }
            }
            else
            {
                _revokedStoreReadFailed = false;
            }

            string storePath = Path.Combine(dataDir, "trust-store.txt");
            if (!File.Exists(storePath))
            {
                _trustStoreDecryptFailed = false;
                return;
            }

            if (!TryReadProtectedOrLegacyText(storePath, out string text, out bool trustWasLegacy))
            {
                _trustStoreDecryptFailed = true;
                return;
            }

            _trustStoreDecryptFailed = false;
            if (trustWasLegacy)
                TryMigrateLegacyToDpapi(storePath, text);

            long nowMono = Environment.TickCount64;
            foreach (TrustedPeerRecord rec in TrustStoreCodec.DeserializeTrusted(text, nowMono))
            {
                if (!trustStore.IsRevoked(rec.DeviceId))
                {
                    trustStore.Trust(rec.DeviceId, rec.DisplayName, rec.PairedAtMonoMs, rec.PairSecretHex);
                }
            }
        }
    }

    public static void SaveTrustStore(string dataDir, TrustStore trustStore)
    {
        lock (StoreLock)
        {
            string storePath = Path.Combine(dataDir, "trust-store.txt");
            if (_trustStoreDecryptFailed && File.Exists(storePath))
                throw new InvalidOperationException("Refusing to overwrite trust-store.txt after DPAPI decryption failure.");

            string revokedPath = Path.Combine(dataDir, "revoked-store.txt");
            if (_revokedStoreReadFailed && File.Exists(revokedPath))
                throw new InvalidOperationException("Refusing to overwrite revoked-store.txt after prior read/decryption failure.");

            // Write revoked-store first (fail-closed) so a partial failure never persists trust updates without revocations.
            string revokedBody = TrustStoreCodec.SerializeRevoked(trustStore.ListRevoked());
            byte[] revokedPlain = Encoding.UTF8.GetBytes(revokedBody);
            try
            {
                WriteDpapiProtectedAtomic(revokedPath, revokedPlain);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(revokedPlain);
            }

            string body = TrustStoreCodec.SerializeTrusted(trustStore.ListTrusted());
            byte[] trustPlain = Encoding.UTF8.GetBytes(body);
            try
            {
                WriteDpapiProtectedAtomic(storePath, trustPlain);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(trustPlain);
            }
        }
    }

    public static void SaveSerializedRevoked(string dataDir, string serializedRevoked)
    {
        lock (StoreLock)
        {
            string revokedPath = Path.Combine(dataDir, "revoked-store.txt");
            if (_revokedStoreReadFailed && File.Exists(revokedPath))
                throw new InvalidOperationException("Refusing to overwrite revoked-store.txt after prior read/decryption failure.");
            byte[] plain = Encoding.UTF8.GetBytes(serializedRevoked);
            try { WriteDpapiProtectedAtomic(revokedPath, plain); }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
    }

    public static void SaveSerializedTrusted(string dataDir, string serializedTrusted)
    {
        lock (StoreLock)
        {
            string storePath = Path.Combine(dataDir, "trust-store.txt");
            if (_trustStoreDecryptFailed && File.Exists(storePath))
                throw new InvalidOperationException("Refusing to overwrite trust-store.txt after DPAPI decryption failure.");
            byte[] plain = Encoding.UTF8.GetBytes(serializedTrusted);
            try { WriteDpapiProtectedAtomic(storePath, plain); }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
    }

    private static bool TryReadProtectedOrLegacyText(string path, out string text, out bool isLegacyPlaintext)
    {
        text = string.Empty;
        isLegacyPlaintext = false;
        byte[] raw;
        try
        {
            raw = File.ReadAllBytes(path);
        }
        catch (Exception ex)
        {
            Trace.TraceWarning(
                "AppIdentityStorage: failed to read store file ({0}, HResult=0x{1:X8}).",
                ex.GetType().Name,
                ex.HResult);
            return false;
        }

        if (raw.Length >= DpapiMagic.Length && raw.AsSpan(0, DpapiMagic.Length).SequenceEqual(DpapiMagic))
        {
            if (raw.Length == DpapiMagic.Length)
            {
                Trace.TraceWarning("AppIdentityStorage: truncated CVDP1 store file with empty ciphertext.");
                return false;
            }
            if (!EdgeSettingsStore.TryUnprotectBytes(raw[DpapiMagic.Length..], out byte[] plain))
            {
                Trace.TraceWarning("AppIdentityStorage: DPAPI decryption failed for store file.");
                return false;
            }
            try
            {
                text = Encoding.UTF8.GetString(plain);
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }
        }

        try
        {
            text = Encoding.UTF8.GetString(raw);
            isLegacyPlaintext = true;
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
        }
    }

    private static void TryMigrateLegacyToDpapi(string path, string text)
    {
        byte[] plain = Encoding.UTF8.GetBytes(text);
        try
        {
            WriteDpapiProtectedAtomic(path, plain);
        }
        catch (Exception ex)
        {
            Trace.TraceWarning(
                "AppIdentityStorage: legacy plaintext migration failed ({0}, HResult=0x{1:X8}).",
                ex.GetType().Name,
                ex.HResult);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    private static void WriteDpapiProtectedAtomic(string path, byte[] plain)
    {
        byte[] cipher = EdgeSettingsStore.ProtectBytes(plain);
        if (cipher.Length == 0)
            throw new InvalidOperationException($"DPAPI ProtectBytes failed for {Path.GetFileName(path)}.");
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
            try
            {
                if (File.Exists(tmp)) File.Delete(tmp);
            }
            catch
            {
                // Best-effort temp cleanup.
            }
            throw;
        }
    }
}
