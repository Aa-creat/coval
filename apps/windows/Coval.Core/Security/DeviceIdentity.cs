using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Coval.Core.Security;

public sealed class DeviceIdentity : IDisposable
{
    public X509Certificate2 Certificate { get; }
    public byte[] SpkiFingerprintBytes { get; }
    public string DeviceId { get; }

    public DeviceIdentity(X509Certificate2 certificate)
    {
        Certificate = certificate ?? throw new ArgumentNullException(nameof(certificate));
        byte[] spkiDer = certificate.PublicKey.ExportSubjectPublicKeyInfo();
        SpkiFingerprintBytes = SHA256.HashData(spkiDer);
        DeviceId = Convert.ToHexStringLower(SpkiFingerprintBytes);
    }

    public static DeviceIdentity Generate(string commonName = "coval-device", int validYears = 10)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string safeCn = new string(commonName.Where(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.').ToArray());
        if (string.IsNullOrWhiteSpace(safeCn))
        {
            safeCn = "coval-device";
        }
        var request = new CertificateRequest(
            $"CN={safeCn}",
            ecdsa,
            HashAlgorithmName.SHA256);

        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement,
                true));
        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(
                [new Oid("1.3.6.1.5.5.7.3.1"), new Oid("1.3.6.1.5.5.7.3.2")],
                false));

        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 ephemeral = request.CreateSelfSigned(
            now.AddMinutes(-5),
            now.AddYears(validYears));

        byte[] pfx = ephemeral.Export(X509ContentType.Pfx);
        var persisted = X509CertificateLoader.LoadPkcs12(
            pfx,
            password: null,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);

        return new DeviceIdentity(persisted);
    }

    public static string ComputeDeviceId(X509Certificate2 certificate)
    {
        byte[] spkiDer = certificate.PublicKey.ExportSubjectPublicKeyInfo();
        return Convert.ToHexStringLower(SHA256.HashData(spkiDer));
    }

    public void Dispose() => Certificate.Dispose();
}

public sealed record TrustedPeerRecord(
    string DeviceId,
    string DisplayName,
    long PairedAtMonoMs,
    string? PairSecretHex = null);

public sealed record TrustRotationResult(
    bool Rotated,
    string? ErrorCode = null,
    TrustedPeerRecord? MigratedRecord = null);

public sealed class TrustStore
{
    private readonly object _gate = new();
    private readonly Dictionary<string, TrustedPeerRecord> _trusted = new(StringComparer.Ordinal);
    private readonly HashSet<string> _revoked = new(StringComparer.Ordinal);

    public bool IsTrusted(string deviceId)
    {
        lock (_gate)
        {
            return !_revoked.Contains(deviceId) && _trusted.ContainsKey(deviceId);
        }
    }

    public bool IsRevoked(string deviceId)
    {
        lock (_gate)
        {
            return _revoked.Contains(deviceId);
        }
    }

    public void Trust(string deviceId, string displayName, long monoMs, string? pairSecretHex = null)
    {
        if (string.IsNullOrWhiteSpace(deviceId))
        {
            throw new ArgumentException("deviceId must be non-empty.", nameof(deviceId));
        }
        lock (_gate)
        {
            if (_revoked.Contains(deviceId))
            {
                throw new InvalidOperationException($"Peer {deviceId} is revoked and cannot be trusted.");
            }
            string? existingSecret = _trusted.TryGetValue(deviceId, out var prev) ? prev.PairSecretHex : null;
            string? resolvedSecret = !string.IsNullOrWhiteSpace(pairSecretHex) ? pairSecretHex : existingSecret;
            _trusted[deviceId] = new TrustedPeerRecord(deviceId, displayName, monoMs, resolvedSecret);
        }
    }

    public bool TryGetPairSecret(string deviceId, out byte[] secret32)
    {
        lock (_gate)
        {
            if (!_revoked.Contains(deviceId) && _trusted.TryGetValue(deviceId, out var rec) &&
                !string.IsNullOrWhiteSpace(rec.PairSecretHex) && rec.PairSecretHex.Length == 64)
            {
                try { secret32 = Convert.FromHexString(rec.PairSecretHex); return secret32.Length == 32; }
                catch { }
            }
        }
        secret32 = [];
        return false;
    }

    public void SetPairSecret(string deviceId, byte[] secret32)
    {
        if (secret32.Length != 32) return;
        lock (_gate)
        {
            if (!_revoked.Contains(deviceId) && _trusted.TryGetValue(deviceId, out var rec))
                _trusted[deviceId] = rec with { PairSecretHex = Convert.ToHexStringLower(secret32) };
        }
    }

    public void Unpair(string deviceId)
    {
        lock (_gate)
        {
            _trusted.Remove(deviceId);
            _revoked.Remove(deviceId);
        }
    }

    public void ClearRevoked(string deviceId)
    {
        lock (_gate)
        {
            _revoked.Remove(deviceId);
        }
    }

    public void Revoke(string deviceId)
    {
        lock (_gate)
        {
            _trusted.Remove(deviceId);
            _revoked.Add(deviceId);
        }
    }

    /// <summary>
    /// Atomically migrates a trusted peer record from <paramref name="oldDeviceId"/> to
    /// <paramref name="newDeviceId"/> under the store lock, preserving display name and pair secret.
    /// </summary>
    public TrustRotationResult RotateTrusted(string oldDeviceId, string newDeviceId, long monoMs)
    {
        if (string.IsNullOrWhiteSpace(oldDeviceId) || string.IsNullOrWhiteSpace(newDeviceId))
            return new TrustRotationResult(Rotated: false, ErrorCode: "invalid_device_id");
        if (string.Equals(oldDeviceId, newDeviceId, StringComparison.Ordinal))
            return new TrustRotationResult(Rotated: false, ErrorCode: "same_device_id");

        lock (_gate)
        {
            if (_revoked.Contains(oldDeviceId))
                return new TrustRotationResult(Rotated: false, ErrorCode: "old_device_revoked");
            if (!_trusted.TryGetValue(oldDeviceId, out TrustedPeerRecord? oldRecord))
                return new TrustRotationResult(Rotated: false, ErrorCode: "old_device_not_trusted");
            if (_revoked.Contains(newDeviceId))
                return new TrustRotationResult(Rotated: false, ErrorCode: "new_device_revoked");
            if (_trusted.ContainsKey(newDeviceId))
                return new TrustRotationResult(Rotated: false, ErrorCode: "new_device_already_trusted");

            var migrated = new TrustedPeerRecord(
                newDeviceId,
                oldRecord.DisplayName,
                monoMs,
                oldRecord.PairSecretHex);
            _trusted[newDeviceId] = migrated;
            _trusted.Remove(oldDeviceId);
            return new TrustRotationResult(Rotated: true, MigratedRecord: migrated);
        }
    }

    public IReadOnlyList<TrustedPeerRecord> ListTrusted()
    {
        lock (_gate)
        {
            return [.. _trusted.Values];
        }
    }

    public IReadOnlyList<string> ListRevoked()
    {
        lock (_gate)
        {
            return [.. _revoked];
        }
    }

    public void LoadRevoked(IEnumerable<string> revokedIds)
    {
        lock (_gate)
        {
            foreach (string id in revokedIds)
            {
                if (id.Length == 64)
                {
                    _trusted.Remove(id);
                    _revoked.Add(id);
                }
            }
        }
    }
}
