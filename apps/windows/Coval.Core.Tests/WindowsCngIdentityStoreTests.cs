using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Coval.Core.Security;
using Coval.Platform.Windows;
using Xunit;

namespace Coval.Core.Tests;

public sealed class WindowsCngIdentityStoreTests
{
    private static string CreateTempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"coval-cng-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void CleanupTestDirAndKey(string dir)
    {
        try
        {
            string meta = Path.Combine(dir, WindowsCngIdentityStore.CngKeyFileName);
            if (File.Exists(meta))
            {
                WindowsCngIdentityStore.DeleteCngKeyIfExists(File.ReadAllText(meta, Encoding.UTF8).Trim());
            }
        }
        catch { }
        try { if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true); } catch { }
    }

    [Fact]
    public void FreshIdentity_Uses_NonExportable_CngKey_And_Reloads_Identical_DeviceId()
    {
        string dir = CreateTempDir();
        try
        {
            using DeviceIdentity created = WindowsCngIdentityStore.LoadOrCreatePersistentIdentity(
                dir, "test-host", "Coval-TestIdentity");
            Assert.True(File.Exists(Path.Combine(dir, WindowsCngIdentityStore.CngKeyFileName)));
            Assert.True(File.Exists(Path.Combine(dir, WindowsCngIdentityStore.PublicCertFileName)));
            Assert.False(File.Exists(Path.Combine(dir, WindowsCngIdentityStore.LegacyPfxFileName)));

            string keyName = File.ReadAllText(Path.Combine(dir, WindowsCngIdentityStore.CngKeyFileName), Encoding.UTF8).Trim();
            using (CngKey rawKey = CngKey.Open(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider))
            {
                Assert.Equal(CngExportPolicies.None, rawKey.ExportPolicy);
            }

            using ECDsa? priv = created.Certificate.GetECDsaPrivateKey();
            Assert.NotNull(priv);
            Assert.ThrowsAny<CryptographicException>(() => priv.ExportPkcs8PrivateKey());

            byte[] msg = "coval-cng-sign-test"u8.ToArray();
            byte[] sig = priv.SignData(msg, HashAlgorithmName.SHA256);
            using ECDsa? pub = created.Certificate.GetECDsaPublicKey();
            Assert.NotNull(pub);
            Assert.True(pub.VerifyData(msg, sig, HashAlgorithmName.SHA256));

            using DeviceIdentity reloaded = WindowsCngIdentityStore.LoadOrCreatePersistentIdentity(
                dir, "test-host", "Coval-TestIdentity");
            Assert.Equal(created.DeviceId, reloaded.DeviceId);
        }
        finally
        {
            CleanupTestDirAndKey(dir);
        }
    }

    [Fact]
    public void Migrates_Legacy_Cvdp1_Dpapi_Pfx_To_NonExportable_Cng_Preserving_DeviceId()
    {
        string dir = CreateTempDir();
        try
        {
            using DeviceIdentity legacy = DeviceIdentity.Generate("legacy-host");
            string expectedDeviceId = legacy.DeviceId;
            byte[] pfx = legacy.Certificate.Export(X509ContentType.Pfx);
            byte[] cipher = WindowsCngIdentityStore.ProtectDpapiBytes(pfx);
            Assert.NotEmpty(cipher);

            byte[] magic = "CVDP1"u8.ToArray();
            byte[] framed = new byte[magic.Length + cipher.Length];
            Buffer.BlockCopy(magic, 0, framed, 0, magic.Length);
            Buffer.BlockCopy(cipher, 0, framed, magic.Length, cipher.Length);
            string pfxPath = Path.Combine(dir, WindowsCngIdentityStore.LegacyPfxFileName);
            File.WriteAllBytes(pfxPath, framed);

            using DeviceIdentity migrated = WindowsCngIdentityStore.LoadOrCreatePersistentIdentity(
                dir, "legacy-host", "Coval-TestMigrate");
            Assert.Equal(expectedDeviceId, migrated.DeviceId);
            Assert.False(File.Exists(pfxPath));
            Assert.True(File.Exists(Path.Combine(dir, WindowsCngIdentityStore.CngKeyFileName)));
            Assert.True(File.Exists(Path.Combine(dir, WindowsCngIdentityStore.PublicCertFileName)));

            using ECDsa? priv = migrated.Certificate.GetECDsaPrivateKey();
            Assert.NotNull(priv);
            Assert.ThrowsAny<CryptographicException>(() => priv.ExportPkcs8PrivateKey());

            using DeviceIdentity reloaded = WindowsCngIdentityStore.LoadOrCreatePersistentIdentity(
                dir, "legacy-host", "Coval-TestMigrate");
            Assert.Equal(expectedDeviceId, reloaded.DeviceId);
        }
        finally
        {
            CleanupTestDirAndKey(dir);
        }
    }

    [Fact]
    public void Corrupted_Cvdp1_Pfx_Refuses_To_Overwrite_Existing_Identity()
    {
        string dir = CreateTempDir();
        try
        {
            string pfxPath = Path.Combine(dir, WindowsCngIdentityStore.LegacyPfxFileName);
            byte[] corrupted = [.. "CVDP1"u8, 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03];
            File.WriteAllBytes(pfxPath, corrupted);

            Assert.Throws<InvalidOperationException>(() =>
                WindowsCngIdentityStore.LoadOrCreatePersistentIdentity(dir, "host", "Coval-TestCorrupt"));

            Assert.True(File.Exists(pfxPath));
            Assert.Equal(corrupted, File.ReadAllBytes(pfxPath));
            Assert.False(File.Exists(Path.Combine(dir, WindowsCngIdentityStore.CngKeyFileName)));
        }
        finally
        {
            CleanupTestDirAndKey(dir);
        }
    }

    [Fact]
    public void Missing_Cng_Key_Refuses_To_Overwrite_Existing_Metadata()
    {
        string dir = CreateTempDir();
        try
        {
            string metaPath = Path.Combine(dir, WindowsCngIdentityStore.CngKeyFileName);
            string cerPath = Path.Combine(dir, WindowsCngIdentityStore.PublicCertFileName);
            File.WriteAllText(metaPath, "Coval-NonExistent-Key-12345678", Encoding.UTF8);
            File.WriteAllBytes(cerPath, [0x30, 0x00]);

            Assert.Throws<InvalidOperationException>(() =>
                WindowsCngIdentityStore.LoadOrCreatePersistentIdentity(dir, "host", "Coval-TestMissing"));

            Assert.Equal("Coval-NonExistent-Key-12345678", File.ReadAllText(metaPath, Encoding.UTF8));
        }
        finally
        {
            CleanupTestDirAndKey(dir);
        }
    }
}
