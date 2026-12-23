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
    long PairedAtMonoMs);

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

    public void Trust(string deviceId, string displayName, long monoMs)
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
            _trusted[deviceId] = new TrustedPeerRecord(deviceId, displayName, monoMs);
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

    public void Revoke(string deviceId)
    {
        lock (_gate)
        {
            _trusted.Remove(deviceId);
            _revoked.Add(deviceId);
        }
    }

    public IReadOnlyList<TrustedPeerRecord> ListTrusted()
    {
        lock (_gate)
        {
            return [.. _trusted.Values];
        }
    }
}
