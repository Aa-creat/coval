using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Coval.Core.Protocol;

public static class SasAndQrCrypto
{
    private static ReadOnlySpan<byte> SasCommitDomain => "coval-sas-commit-v1"u8;
    private static ReadOnlySpan<byte> SasDeriveDomain => "coval-sas-v1"u8;
    private static ReadOnlySpan<byte> QrScannerDomain => "coval-qr-scanner-v1"u8;
    private static ReadOnlySpan<byte> QrHostDomain => "coval-qr-host-v1"u8;
    private static ReadOnlySpan<byte> GboardBridgeSasDomain => "coval-bridge-sas-v1"u8;

    public static byte[] ComputeSasCommit(
        ReadOnlySpan<byte> fpInitiator,
        ReadOnlySpan<byte> fpResponder,
        ReadOnlySpan<byte> nonceInitiator)
    {
        ValidateLength(fpInitiator, 32, nameof(fpInitiator));
        ValidateLength(fpResponder, 32, nameof(fpResponder));
        ValidateLength(nonceInitiator, 32, nameof(nonceInitiator));

        Span<byte> buf = stackalloc byte[SasCommitDomain.Length + 96];
        SasCommitDomain.CopyTo(buf);
        fpInitiator.CopyTo(buf[SasCommitDomain.Length..]);
        fpResponder.CopyTo(buf[(SasCommitDomain.Length + 32)..]);
        nonceInitiator.CopyTo(buf[(SasCommitDomain.Length + 64)..]);
        return SHA256.HashData(buf);
    }

    public static bool VerifySasCommit(
        ReadOnlySpan<byte> expectedCommit,
        ReadOnlySpan<byte> fpInitiator,
        ReadOnlySpan<byte> fpResponder,
        ReadOnlySpan<byte> revealedNonceInitiator)
    {
        if (expectedCommit.Length != 32)
        {
            return false;
        }
        byte[] actual = ComputeSasCommit(fpInitiator, fpResponder, revealedNonceInitiator);
        return CryptographicOperations.FixedTimeEquals(expectedCommit, actual);
    }

    public static string DeriveSixDigitSas(
        ReadOnlySpan<byte> fpInitiator,
        ReadOnlySpan<byte> fpResponder,
        ReadOnlySpan<byte> nonceInitiator,
        ReadOnlySpan<byte> nonceResponder)
    {
        ValidateLength(fpInitiator, 32, nameof(fpInitiator));
        ValidateLength(fpResponder, 32, nameof(fpResponder));
        ValidateLength(nonceInitiator, 32, nameof(nonceInitiator));
        ValidateLength(nonceResponder, 32, nameof(nonceResponder));

        Span<byte> buf = stackalloc byte[SasDeriveDomain.Length + 128];
        SasDeriveDomain.CopyTo(buf);
        fpInitiator.CopyTo(buf[SasDeriveDomain.Length..]);
        fpResponder.CopyTo(buf[(SasDeriveDomain.Length + 32)..]);
        nonceInitiator.CopyTo(buf[(SasDeriveDomain.Length + 64)..]);
        nonceResponder.CopyTo(buf[(SasDeriveDomain.Length + 96)..]);

        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(buf, digest);
        uint u31 = BinaryPrimitives.ReadUInt32BigEndian(digest[..4]) & 0x7FFFFFFFu;
        uint code = u31 % 1_000_000u;
        return code.ToString("D6");
    }

    public static string ComputeGboardBridgeSas4Digits(
        ReadOnlySpan<byte> clientNonce,
        ReadOnlySpan<byte> hostNonce,
        string covalCertSha256)
    {
        ValidateLength(clientNonce, 16, nameof(clientNonce));
        ValidateLength(hostNonce, 16, nameof(hostNonce));
        ArgumentException.ThrowIfNullOrWhiteSpace(covalCertSha256);
        string normalizedCert = covalCertSha256.Trim().ToLowerInvariant();
        if (normalizedCert.Length != 64) throw new ArgumentException("covalCertSha256 must be 64 hex chars.", nameof(covalCertSha256));
        byte[] certBytes = Encoding.UTF8.GetBytes(normalizedCert);
        byte[] buf = new byte[GboardBridgeSasDomain.Length + clientNonce.Length + hostNonce.Length + certBytes.Length];
        int pos = 0;
        GboardBridgeSasDomain.CopyTo(buf.AsSpan(pos)); pos += GboardBridgeSasDomain.Length;
        clientNonce.CopyTo(buf.AsSpan(pos)); pos += clientNonce.Length;
        hostNonce.CopyTo(buf.AsSpan(pos)); pos += hostNonce.Length;
        certBytes.CopyTo(buf.AsSpan(pos));

        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(buf, digest);
        uint u31 = BinaryPrimitives.ReadUInt32BigEndian(digest[..4]) & 0x7FFFFFFFu;
        return (u31 % 10_000u).ToString("D4");
    }

    public static byte[] ComputeQrScannerHmac(
        ReadOnlySpan<byte> kQr,
        ReadOnlySpan<byte> fpScanner,
        ReadOnlySpan<byte> fpHost,
        ReadOnlySpan<byte> sessionNonce) =>
        ComputeDirectionalQrHmac(QrScannerDomain, kQr, fpScanner, fpHost, sessionNonce);

    public static byte[] ComputeQrHostHmac(
        ReadOnlySpan<byte> kQr,
        ReadOnlySpan<byte> fpScanner,
        ReadOnlySpan<byte> fpHost,
        ReadOnlySpan<byte> sessionNonce) =>
        ComputeDirectionalQrHmac(QrHostDomain, kQr, fpScanner, fpHost, sessionNonce);

    private static byte[] ComputeDirectionalQrHmac(
        ReadOnlySpan<byte> domain,
        ReadOnlySpan<byte> kQr,
        ReadOnlySpan<byte> fpScanner,
        ReadOnlySpan<byte> fpHost,
        ReadOnlySpan<byte> sessionNonce)
    {
        ValidateLength(kQr, 32, nameof(kQr));
        ValidateLength(fpScanner, 32, nameof(fpScanner));
        ValidateLength(fpHost, 32, nameof(fpHost));
        ValidateLength(sessionNonce, 32, nameof(sessionNonce));

        Span<byte> msg = stackalloc byte[domain.Length + 96];
        domain.CopyTo(msg);
        fpScanner.CopyTo(msg[domain.Length..]);
        fpHost.CopyTo(msg[(domain.Length + 32)..]);
        sessionNonce.CopyTo(msg[(domain.Length + 64)..]);
        return HMACSHA256.HashData(kQr, msg);
    }

    public static bool NegotiateVersion(int localMax, int localMin, int remoteMax, int remoteMin, out int effective)
    {
        effective = Math.Min(localMax, remoteMax);
        return effective >= Math.Max(localMin, remoteMin);
    }

    private static void ValidateLength(ReadOnlySpan<byte> span, int expected, string name)
    {
        if (span.Length != expected)
        {
            throw new ArgumentException($"{name} must be exactly {expected} bytes.", name);
        }
    }
}
