using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Coval.Core.Security;

namespace Coval.Platform.Windows;

/// <summary>
/// Windows CNG non-exportable ECDSA P-256 identity store with automatic migration
/// from legacy DPAPI-wrapped (CVDP1) or plaintext identity.pfx files.
/// Preserves the existing DeviceId on migration and refuses to overwrite on decryption
/// or CNG container open failure.
/// </summary>
public static partial class WindowsCngIdentityStore
{
    public const string CngKeyFileName = "identity.cng";
    public const string PublicCertFileName = "identity.cer";
    public const string LegacyPfxFileName = "identity.pfx";

    private const uint CryptProtectUiForbidden = 0x1;
    private static readonly byte[] DpapiMagic = "CVDP1"u8.ToArray();

    public static DeviceIdentity LoadOrCreatePersistentIdentity(
        string dataDir,
        string? commonName = null,
        string? keyNamePrefix = null)
    {
        Directory.CreateDirectory(dataDir);
        string cngMetaPath = Path.Combine(dataDir, CngKeyFileName);
        string cerPath = Path.Combine(dataDir, PublicCertFileName);
        string pfxPath = Path.Combine(dataDir, LegacyPfxFileName);

        if (File.Exists(cngMetaPath))
        {
            return LoadFromCngContainer(cngMetaPath, cerPath);
        }

        if (File.Exists(pfxPath))
        {
            return MigrateFromLegacyPfx(dataDir, pfxPath, cngMetaPath, cerPath, keyNamePrefix);
        }

        return CreateNewCngIdentity(cngMetaPath, cerPath, commonName ?? Environment.MachineName, keyNamePrefix);
    }

    public static void DeleteCngKeyIfExists(string keyName)
    {
        if (string.IsNullOrWhiteSpace(keyName)) return;
        try
        {
            if (CngKey.Exists(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider))
            {
                using CngKey key = CngKey.Open(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider);
                key.Delete();
            }
        }
        catch { }
    }

    public sealed class StagedCngIdentity : IDisposable
    {
        private int _disposed;

        internal StagedCngIdentity(string keyName, byte[] publicCertDer, DeviceIdentity identity)
        {
            KeyName = keyName;
            PublicCertDer = publicCertDer;
            Identity = identity;
        }

        public string KeyName { get; }
        public byte[] PublicCertDer { get; }
        public DeviceIdentity Identity { get; }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            Identity.Dispose();
        }
    }

    /// <summary>
    /// Generates a brand-new non-exportable CNG ECDSA P-256 key and self-signed cert in a unique
    /// container without modifying active identity.cng / identity.cer files (two-phase rotation).
    /// </summary>
    public static StagedCngIdentity StageCandidateCngIdentity(
        string dataDir,
        string? commonName = null,
        string? keyNamePrefix = null)
    {
        Directory.CreateDirectory(dataDir);
        string baseName = BuildKeyName(keyNamePrefix, dataDir);
        Span<byte> rand = stackalloc byte[4];
        RandomNumberGenerator.Fill(rand);
        string candidateKeyName = $"{baseName}-rot-{Convert.ToHexStringLower(rand)}";
        var createParams = new CngKeyCreationParameters
        {
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.Signing | CngKeyUsages.KeyAgreement,
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
            KeyCreationOptions = CngKeyCreationOptions.OverwriteExistingKey
        };

        bool succeeded = false;
        try
        {
            using CngKey cngKey = CngKey.Create(CngAlgorithm.ECDsaP256, candidateKeyName, createParams);
            using var ecdsa = new ECDsaCng(cngKey);
            byte[] publicDer = CreateSelfSignedPublicCertDer(ecdsa, commonName ?? Environment.MachineName);
            using X509Certificate2 pubCert = X509CertificateLoader.LoadCertificate(publicDer);
            X509Certificate2 bound = pubCert.CopyWithPrivateKey(ecdsa);
            var result = new StagedCngIdentity(candidateKeyName, publicDer, new DeviceIdentity(bound));
            succeeded = true;
            return result;
        }
        finally
        {
            if (!succeeded)
            {
                DeleteCngKeyIfExists(candidateKeyName);
            }
        }
    }

    /// <summary>
    /// Atomically promotes a staged CNG identity to active identity.cer / identity.cng
    /// with backup-and-restore on failure, and deletes the superseded CNG key container best-effort.
    /// </summary>
    public static DeviceIdentity CommitStagedCngIdentity(string dataDir, StagedCngIdentity staged)
    {
        ArgumentNullException.ThrowIfNull(staged);
        Directory.CreateDirectory(dataDir);
        string cngMetaPath = Path.Combine(dataDir, CngKeyFileName);
        string cerPath = Path.Combine(dataDir, PublicCertFileName);
        string? oldKeyName = File.Exists(cngMetaPath)
            ? File.ReadAllText(cngMetaPath, Encoding.UTF8).Trim()
            : null;
        byte[]? previousCer = File.Exists(cerPath) ? File.ReadAllBytes(cerPath) : null;

        DeviceIdentity committed;
        try
        {
            WriteAtomicBytes(cerPath, staged.PublicCertDer);
            WriteAtomicText(cngMetaPath, staged.KeyName);
            committed = LoadFromCngContainer(cngMetaPath, cerPath);
        }
        catch
        {
            if (previousCer is not null)
            {
                try { WriteAtomicBytes(cerPath, previousCer); } catch { }
            }
            else
            {
                try { if (File.Exists(cerPath)) File.Delete(cerPath); } catch { }
            }
            if (!string.IsNullOrWhiteSpace(oldKeyName))
            {
                try { WriteAtomicText(cngMetaPath, oldKeyName); } catch { }
            }
            else
            {
                try { if (File.Exists(cngMetaPath)) File.Delete(cngMetaPath); } catch { }
            }
            throw;
        }

        if (!string.IsNullOrWhiteSpace(oldKeyName) &&
            !string.Equals(oldKeyName, staged.KeyName, StringComparison.Ordinal))
        {
            DeleteCngKeyIfExists(oldKeyName);
        }
        return committed;
    }

    /// <summary>
    /// Disposes and deletes a staged candidate CNG key container without touching the active identity.
    /// </summary>
    public static void RollbackStagedCngIdentity(StagedCngIdentity staged)
    {
        ArgumentNullException.ThrowIfNull(staged);
        staged.Dispose();
        DeleteCngKeyIfExists(staged.KeyName);
    }

    public static unsafe byte[] ProtectDpapiBytes(byte[] plain)
    {
        if (plain.Length == 0) return [];
        fixed (byte* pIn = plain)
        {
            var inBlob = new DATA_BLOB { cbData = (uint)plain.Length, pbData = (nint)pIn };
            if (!CryptProtectData(in inBlob, "CovalSecret", nint.Zero, nint.Zero, nint.Zero, CryptProtectUiForbidden, out DATA_BLOB outBlob))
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

    public static unsafe bool TryUnprotectDpapiBytes(byte[] cipher, out byte[] plain)
    {
        plain = [];
        if (cipher.Length == 0) return false;
        fixed (byte* pIn = cipher)
        {
            var inBlob = new DATA_BLOB { cbData = (uint)cipher.Length, pbData = (nint)pIn };
            if (!CryptUnprotectData(in inBlob, nint.Zero, nint.Zero, nint.Zero, nint.Zero, CryptProtectUiForbidden, out DATA_BLOB outBlob))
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

    private static DeviceIdentity LoadFromCngContainer(string cngMetaPath, string cerPath)
    {
        string keyName = File.ReadAllText(cngMetaPath, Encoding.UTF8).Trim();
        if (string.IsNullOrWhiteSpace(keyName) || !File.Exists(cerPath))
        {
            throw new InvalidOperationException("CNG identity metadata or certificate is missing/corrupt; refusing to overwrite existing identity.");
        }
        if (!CngKey.Exists(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider))
        {
            throw new InvalidOperationException($"CNG key container '{keyName}' not found; refusing to overwrite existing identity.");
        }

        CngKey cngKey = CngKey.Open(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider);
        try
        {
            using var ecdsa = new ECDsaCng(cngKey);
            using X509Certificate2 pubCert = X509CertificateLoader.LoadCertificateFromFile(cerPath);
            X509Certificate2 bound = pubCert.CopyWithPrivateKey(ecdsa);
            return new DeviceIdentity(bound);
        }
        finally
        {
            cngKey.Dispose();
        }
    }

    private static DeviceIdentity MigrateFromLegacyPfx(
        string dataDir,
        string pfxPath,
        string cngMetaPath,
        string cerPath,
        string? keyNamePrefix)
    {
        byte[] raw = File.ReadAllBytes(pfxPath);
        byte[] pfxBytes;
        if (raw.Length > DpapiMagic.Length && raw.AsSpan(0, DpapiMagic.Length).SequenceEqual(DpapiMagic))
        {
            if (!TryUnprotectDpapiBytes(raw[DpapiMagic.Length..], out pfxBytes))
            {
                throw new InvalidOperationException("Failed to decrypt DPAPI-protected identity.pfx; refusing to overwrite existing identity.");
            }
        }
        else
        {
            pfxBytes = raw;
        }

        try
        {
            using X509Certificate2 legacyCert = X509CertificateLoader.LoadPkcs12(
                pfxBytes,
                password: null,
                X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet);
            using ECDsa? legacyKey = legacyCert.GetECDsaPrivateKey();
            if (legacyKey is null)
            {
                throw new InvalidOperationException("Legacy identity.pfx does not contain an ECDSA private key; refusing to overwrite existing identity.");
            }

            ECParameters ecParams = legacyKey.ExportParameters(includePrivateParameters: true);
            byte[] eccBlob = BuildEccPrivateBlobP256(ecParams);
            string keyName = BuildKeyName(keyNamePrefix, dataDir);
            try
            {
                var createParams = new CngKeyCreationParameters
                {
                    ExportPolicy = CngExportPolicies.None,
                    KeyUsage = CngKeyUsages.Signing | CngKeyUsages.KeyAgreement,
                    Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
                    KeyCreationOptions = CngKeyCreationOptions.OverwriteExistingKey
                };
                createParams.Parameters.Add(new CngProperty(
                    CngKeyBlobFormat.EccPrivateBlob.Format,
                    eccBlob,
                    CngPropertyOptions.None));

                using CngKey importedKey = CngKey.Create(CngAlgorithm.ECDsaP256, keyName, createParams);
                byte[] publicDer = legacyCert.Export(X509ContentType.Cert);
                WriteAtomicBytes(cerPath, publicDer);
                WriteAtomicText(cngMetaPath, keyName);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(eccBlob);
                if (ecParams.D is not null)
                {
                    CryptographicOperations.ZeroMemory(ecParams.D);
                }
            }

            SecureDeleteFile(pfxPath);
            return LoadFromCngContainer(cngMetaPath, cerPath);
        }
        finally
        {
            if (!ReferenceEquals(pfxBytes, raw))
            {
                CryptographicOperations.ZeroMemory(pfxBytes);
            }
        }
    }

    private static DeviceIdentity CreateNewCngIdentity(
        string cngMetaPath,
        string cerPath,
        string commonName,
        string? keyNamePrefix)
    {
        string keyName = BuildKeyName(keyNamePrefix, Path.GetDirectoryName(cngMetaPath) ?? string.Empty);
        var createParams = new CngKeyCreationParameters
        {
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.Signing | CngKeyUsages.KeyAgreement,
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
            KeyCreationOptions = CngKeyCreationOptions.OverwriteExistingKey
        };

        using CngKey cngKey = CngKey.Create(CngAlgorithm.ECDsaP256, keyName, createParams);
        using var ecdsa = new ECDsaCng(cngKey);
        byte[] publicDer = CreateSelfSignedPublicCertDer(ecdsa, commonName);
        WriteAtomicBytes(cerPath, publicDer);
        WriteAtomicText(cngMetaPath, keyName);

        return LoadFromCngContainer(cngMetaPath, cerPath);
    }

    private static byte[] CreateSelfSignedPublicCertDer(ECDsa ecdsa, string commonName)
    {
        string safeCn = new string(commonName.Where(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.').ToArray());
        if (string.IsNullOrWhiteSpace(safeCn)) safeCn = "coval-device";

        var request = new CertificateRequest($"CN={safeCn}", ecdsa, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement,
            true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid("1.3.6.1.5.5.7.3.1"), new Oid("1.3.6.1.5.5.7.3.2")],
            false));

        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 selfSigned = request.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(10));
        return selfSigned.Export(X509ContentType.Cert);
    }

    private static byte[] BuildEccPrivateBlobP256(ECParameters ecParams)
    {
        if (ecParams.Q.X is null || ecParams.Q.Y is null || ecParams.D is null)
        {
            throw new CryptographicException("Legacy ECDSA key is missing P-256 curve coordinates.");
        }

        const int coordLen = 32;
        if (ecParams.Q.X.Length > coordLen || ecParams.Q.Y.Length > coordLen || ecParams.D.Length > coordLen)
        {
            throw new CryptographicException("Legacy ECDSA key is not a P-256 key.");
        }

        byte[] blob = new byte[8 + (coordLen * 3)];
        // BCRYPT_ECDSA_PRIVATE_P256_MAGIC = 0x32534345 ("ECS2")
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(blob.AsSpan(0, 4), 0x32534345u);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(blob.AsSpan(4, 4), coordLen);
        ecParams.Q.X.CopyTo(blob, 8 + (coordLen - ecParams.Q.X.Length));
        ecParams.Q.Y.CopyTo(blob, 8 + coordLen + (coordLen - ecParams.Q.Y.Length));
        ecParams.D.CopyTo(blob, 8 + (coordLen * 2) + (coordLen - ecParams.D.Length));
        return blob;
    }

    private static string BuildKeyName(string? prefix, string dataDir)
    {
        string p = string.IsNullOrWhiteSpace(prefix) ? "Coval-DeviceIdentity-v1" : prefix.Trim();
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(Path.GetFullPath(dataDir).ToLowerInvariant()));
        return $"{p}-{Convert.ToHexStringLower(hash.AsSpan(0, 8))}";
    }

    private static void WriteAtomicBytes(string path, byte[] data)
    {
        string tmp = $"{path}.{Guid.NewGuid():N}.tmp";
        File.WriteAllBytes(tmp, data);
        File.Move(tmp, path, overwrite: true);
    }

    private static void WriteAtomicText(string path, string content)
    {
        string tmp = $"{path}.{Guid.NewGuid():N}.tmp";
        File.WriteAllText(tmp, content, Encoding.UTF8);
        File.Move(tmp, path, overwrite: true);
    }

    private static void SecureDeleteFile(string path)
    {
        try
        {
            if (!File.Exists(path)) return;
            long len = new FileInfo(path).Length;
            if (len > 0 && len <= 1024 * 1024)
            {
                File.WriteAllBytes(path, new byte[len]);
            }
            File.Delete(path);
        }
        catch { }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB { public uint cbData; public nint pbData; }

    [LibraryImport("crypt32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptProtectData(in DATA_BLOB pDataIn, string? szDataDescr, nint pOptionalEntropy, nint pvReserved, nint pPromptStruct, uint dwFlags, out DATA_BLOB pDataOut);

    [LibraryImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptUnprotectData(in DATA_BLOB pDataIn, nint ppszDataDescr, nint pOptionalEntropy, nint pvReserved, nint pPromptStruct, uint dwFlags, out DATA_BLOB pDataOut);

    [LibraryImport("kernel32.dll")]
    private static partial nint LocalFree(nint hMem);
}
