using System.Security.Cryptography.X509Certificates;
using System.Text;
using Coval.Core.Security;

namespace Coval.App;

/// <summary>
/// DPAPI-protected persistent storage for Windows mTLS identity private key,
/// trusted peers (with per-pair high-entropy secrets), and persistent revocation list.
/// </summary>
internal static class AppIdentityStorage
{
    private static readonly byte[] DpapiMagic = "CVDP1"u8.ToArray();

    public static DeviceIdentity LoadOrCreatePersistentIdentity(string dataDir)
    {
        string pfxPath = Path.Combine(dataDir, "identity.pfx");
        if (File.Exists(pfxPath))
        {
            try
            {
                byte[] raw = File.ReadAllBytes(pfxPath);
                byte[] pfx;
                bool needsMigration = false;
                if (raw.Length > DpapiMagic.Length && raw.AsSpan(0, DpapiMagic.Length).SequenceEqual(DpapiMagic))
                {
                    if (!EdgeSettingsStore.TryUnprotectBytes(raw[DpapiMagic.Length..], out pfx))
                        throw new InvalidOperationException("Failed to decrypt DPAPI identity.pfx");
                }
                else
                {
                    pfx = raw;
                    needsMigration = true;
                }
                X509Certificate2 cert = X509CertificateLoader.LoadPkcs12(
                    pfx,
                    password: null,
                    X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
                if (needsMigration) WriteDpapiProtectedAtomic(pfxPath, pfx);
                return new DeviceIdentity(cert);
            }
            catch { }
        }

        DeviceIdentity created = DeviceIdentity.Generate(Environment.MachineName);
        try
        {
            byte[] pfx = created.Certificate.Export(X509ContentType.Pfx);
            WriteDpapiProtectedAtomic(pfxPath, pfx);
        }
        catch { }
        return created;
    }

    public static void LoadTrustStore(string dataDir, TrustStore trustStore)
    {
        string revokedPath = Path.Combine(dataDir, "revoked-store.txt");
        if (File.Exists(revokedPath))
        {
            try
            {
                var ids = File.ReadAllLines(revokedPath).Select(l => l.Trim()).Where(l => l.Length == 64);
                trustStore.LoadRevoked(ids);
            }
            catch { }
        }

        string storePath = Path.Combine(dataDir, "trust-store.txt");
        if (!File.Exists(storePath)) return;
        byte[] raw = File.ReadAllBytes(storePath);
        string text;
        if (raw.Length > DpapiMagic.Length && raw.AsSpan(0, DpapiMagic.Length).SequenceEqual(DpapiMagic))
        {
            if (!EdgeSettingsStore.TryUnprotectBytes(raw[DpapiMagic.Length..], out byte[] plain)) return;
            text = Encoding.UTF8.GetString(plain);
        }
        else
        {
            text = Encoding.UTF8.GetString(raw);
        }

        foreach (string line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            string[] parts = line.Split('|');
            if (parts.Length < 2) continue;
            string id = parts[0].Trim();
            string name = parts[1].Trim();
            string? secretHex = parts.Length >= 3 && parts[2].Trim().Length == 64 ? parts[2].Trim() : null;
            if (id.Length == 64 && name.Length > 0 && !trustStore.IsRevoked(id))
            {
                trustStore.Trust(id, name, Environment.TickCount64, secretHex);
            }
        }
    }

    public static void SaveTrustStore(string dataDir, TrustStore trustStore)
    {
        string storePath = Path.Combine(dataDir, "trust-store.txt");
        IReadOnlyList<TrustedPeerRecord> trusted = trustStore.ListTrusted();
        string body = string.Join("\n", trusted.Select(p =>
            string.IsNullOrWhiteSpace(p.PairSecretHex)
                ? $"{p.DeviceId}|{p.DisplayName.Replace('|', ' ')}"
                : $"{p.DeviceId}|{p.DisplayName.Replace('|', ' ')}|{p.PairSecretHex}"));
        WriteDpapiProtectedAtomic(storePath, Encoding.UTF8.GetBytes(body));

        string revokedPath = Path.Combine(dataDir, "revoked-store.txt");
        IReadOnlyList<string> revoked = trustStore.ListRevoked();
        WriteAtomicText(revokedPath, string.Join("\n", revoked));
    }

    private static void WriteDpapiProtectedAtomic(string path, byte[] plain)
    {
        byte[] cipher = EdgeSettingsStore.ProtectBytes(plain);
        if (cipher.Length == 0) return;
        byte[] framed = new byte[DpapiMagic.Length + cipher.Length];
        Buffer.BlockCopy(DpapiMagic, 0, framed, 0, DpapiMagic.Length);
        Buffer.BlockCopy(cipher, 0, framed, DpapiMagic.Length, cipher.Length);
        string tmp = $"{path}.{Guid.NewGuid():N}.tmp";
        File.WriteAllBytes(tmp, framed);
        File.Move(tmp, path, overwrite: true);
    }

    private static void WriteAtomicText(string path, string content)
    {
        string tmp = $"{path}.{Guid.NewGuid():N}.tmp";
        File.WriteAllText(tmp, content, Encoding.UTF8);
        File.Move(tmp, path, overwrite: true);
    }
}
