using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Coval.Core.Doorbell;
using Coval.Platform.Windows;
using Xunit;

namespace Coval.Core.Tests;

public sealed class WindowsEdgeCredentialProtectorTests
{
    [Fact]
    public void ProtectString_WithEntropy_RoundTrips_WithoutLegacyFallback()
    {
        if (!OperatingSystem.IsWindows()) return;

        string cipherB64 = WindowsEdgeCredentialProtector.ProtectString("tok-secret-edge-12345");
        Assert.False(string.IsNullOrWhiteSpace(cipherB64));
        Assert.DoesNotContain("tok-secret-edge-12345", cipherB64, StringComparison.Ordinal);

        bool ok = WindowsEdgeCredentialProtector.TryUnprotectString(cipherB64, out string plain, out bool usedLegacy);
        Assert.True(ok);
        Assert.False(usedLegacy);
        Assert.Equal("tok-secret-edge-12345", plain);
    }

    [Fact]
    public void TryUnprotectString_FallsBack_ToLegacyNoEntropy_AndFlagsMigration()
    {
        if (!OperatingSystem.IsWindows()) return;

        // Protect with null entropy to simulate pre-hardening DPAPI blob.
        byte[] legacyCipher = WindowsEdgeCredentialProtector.ProtectBytes("legacy-edge-token"u8.ToArray(), entropy: null);
        string legacyB64 = Convert.ToBase64String(legacyCipher);

        bool ok = WindowsEdgeCredentialProtector.TryUnprotectString(legacyB64, out string plain, out bool usedLegacy);
        Assert.True(ok);
        Assert.True(usedLegacy);
        Assert.Equal("legacy-edge-token", plain);
    }

    [Fact]
    public void LoadOrMigratePfxBytes_MigratesPlaintextToCvdp1_AndReloadsIdentically()
    {
        if (!OperatingSystem.IsWindows()) return;

        string dir = Path.Combine(Path.GetTempPath(), $"coval-edge-pfx-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            string pfxPath = Path.Combine(dir, "edge-client.pfx");
            byte[] originalPfx = CreateSelfSignedPfxBytes();
            File.WriteAllBytes(pfxPath, originalPfx);
            Assert.False(WindowsEdgeCredentialProtector.HasCvdp1Header(File.ReadAllBytes(pfxPath)));

            byte[] firstLoad = WindowsEdgeCredentialProtector.LoadOrMigratePfxBytes(pfxPath);
            Assert.Equal(originalPfx, firstLoad);

            byte[] diskAfterMigration = File.ReadAllBytes(pfxPath);
            Assert.True(WindowsEdgeCredentialProtector.HasCvdp1Header(diskAfterMigration));

            byte[] secondLoad = WindowsEdgeCredentialProtector.LoadOrMigratePfxBytes(pfxPath);
            Assert.Equal(originalPfx, secondLoad);

            Func<string, byte[]>? prevHook = EdgeDoorbellClient.ClientCertBytesLoader;
            try
            {
                EdgeDoorbellClient.ClientCertBytesLoader = WindowsEdgeCredentialProtector.LoadOrMigratePfxBytes;
                using X509Certificate2 cert = EdgeDoorbellClient.LoadClientCertificate(pfxPath);
                Assert.True(cert.HasPrivateKey);
            }
            finally
            {
                EdgeDoorbellClient.ClientCertBytesLoader = prevHook;
            }
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void LoadOrMigratePfxBytes_CorruptedCvdp1_ThrowsAndRefusesOverwrite()
    {
        if (!OperatingSystem.IsWindows()) return;

        string dir = Path.Combine(Path.GetTempPath(), $"coval-edge-pfx-corrupt-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            string pfxPath = Path.Combine(dir, "edge-client.pfx");
            byte[] corrupted = [.. "CVDP1"u8, 0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x43, 0x44];
            File.WriteAllBytes(pfxPath, corrupted);

            Assert.Throws<InvalidOperationException>(() => WindowsEdgeCredentialProtector.LoadOrMigratePfxBytes(pfxPath));
            Assert.Equal(corrupted, File.ReadAllBytes(pfxPath));

            // Exact 5-byte truncated "CVDP1" header must also fail closed without overwriting.
            byte[] truncatedMagic = "CVDP1"u8.ToArray();
            Assert.True(WindowsEdgeCredentialProtector.HasCvdp1Header(truncatedMagic));
            File.WriteAllBytes(pfxPath, truncatedMagic);
            Assert.Throws<InvalidOperationException>(() => WindowsEdgeCredentialProtector.LoadOrMigratePfxBytes(pfxPath));
            Assert.Equal(truncatedMagic, File.ReadAllBytes(pfxPath));
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    private static byte[] CreateSelfSignedPfxBytes()
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=coval-edge-test", ecdsa, HashAlgorithmName.SHA256);
        using X509Certificate2 cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        return cert.Export(X509ContentType.Pfx, string.Empty);
    }
}
