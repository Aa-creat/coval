using System.Security.Cryptography;
using System.Text;
using Coval.Core.Protocol;

namespace Coval.Core.Pairing;

public sealed class SasPairingInitiator
{
    private readonly byte[] _fpInit;
    private readonly byte[] _fpResp;
    private readonly byte[] _nonceInit;

    public string CommitHex { get; }
    public string? DerivedSasCode { get; private set; }
    public string? DerivedPairSecretHex { get; private set; }
    public bool LocalConfirmed { get; private set; }
    public bool RemoteConfirmed { get; private set; }
    public bool IsComplete => LocalConfirmed && RemoteConfirmed && DerivedSasCode is not null;

    public SasPairingInitiator(byte[] fpInitiator, byte[] fpResponder, byte[]? explicitNonceInit = null)
    {
        if (fpInitiator.Length != 32 || fpResponder.Length != 32)
        {
            throw new ArgumentException("Fingerprints must be 32 bytes.");
        }
        _fpInit = fpInitiator.ToArray();
        _fpResp = fpResponder.ToArray();
        _nonceInit = explicitNonceInit?.ToArray() ?? RandomNumberGenerator.GetBytes(32);
        if (_nonceInit.Length != 32)
        {
            throw new ArgumentException("Nonce must be 32 bytes.");
        }
        CommitHex = Convert.ToHexStringLower(SasAndQrCrypto.ComputeSasCommit(_fpInit, _fpResp, _nonceInit));
    }

    public SasRevealPayload OnResponderNonce(string nonceResponderHex)
    {
        byte[] nonceResp = Convert.FromHexString(nonceResponderHex);
        if (nonceResp.Length != 32)
        {
            throw new InvalidDataException("Responder nonce must be 32 bytes.");
        }
        DerivedSasCode = SasAndQrCrypto.DeriveSixDigitSas(_fpInit, _fpResp, _nonceInit, nonceResp);
        DerivedPairSecretHex = SasPairSecretKdf.DerivePairSecretHex(_fpInit, _fpResp, _nonceInit, nonceResp);
        return new SasRevealPayload(Convert.ToHexStringLower(_nonceInit));
    }

    public void ConfirmLocal() => LocalConfirmed = true;

    public bool AcceptRemoteConfirm(string? remoteSasCode)
    {
        if (DerivedSasCode is null || !string.Equals(remoteSasCode, DerivedSasCode, StringComparison.Ordinal))
        {
            return false;
        }
        RemoteConfirmed = true;
        return true;
    }
}

public sealed class SasPairingResponder
{
    private readonly byte[] _fpInit;
    private readonly byte[] _fpResp;
    private readonly byte[] _nonceResp;
    private byte[]? _receivedCommit;

    public string? DerivedSasCode { get; private set; }
    public string? DerivedPairSecretHex { get; private set; }
    public bool LocalConfirmed { get; private set; }
    public bool RemoteConfirmed { get; private set; }
    public bool IsComplete => LocalConfirmed && RemoteConfirmed && DerivedSasCode is not null;

    public SasPairingResponder(byte[] fpInitiator, byte[] fpResponder, byte[]? explicitNonceResp = null)
    {
        if (fpInitiator.Length != 32 || fpResponder.Length != 32)
        {
            throw new ArgumentException("Fingerprints must be 32 bytes.");
        }
        _fpInit = fpInitiator.ToArray();
        _fpResp = fpResponder.ToArray();
        _nonceResp = explicitNonceResp?.ToArray() ?? RandomNumberGenerator.GetBytes(32);
        if (_nonceResp.Length != 32)
        {
            throw new ArgumentException("Nonce must be 32 bytes.");
        }
    }

    public SasReplyNoncePayload OnInitiatorCommit(string commitHex)
    {
        byte[] commit = Convert.FromHexString(commitHex);
        if (commit.Length != 32)
        {
            throw new InvalidDataException("Commit must be 32 bytes.");
        }
        _receivedCommit = commit;
        return new SasReplyNoncePayload(Convert.ToHexStringLower(_nonceResp));
    }

    public bool TryVerifyRevealAndDerive(string nonceInitiatorHex, out string? sasCode, out string? errorCode)
    {
        sasCode = null;
        errorCode = null;
        if (_receivedCommit is null)
        {
            errorCode = "ERR_SAS_COMMIT_MISSING";
            return false;
        }

        byte[] nonceInit;
        try
        {
            nonceInit = Convert.FromHexString(nonceInitiatorHex);
        }
        catch (FormatException)
        {
            errorCode = "ERR_SAS_COMMIT_MISMATCH";
            return false;
        }

        if (nonceInit.Length != 32 || !SasAndQrCrypto.VerifySasCommit(_receivedCommit, _fpInit, _fpResp, nonceInit))
        {
            errorCode = "ERR_SAS_COMMIT_MISMATCH";
            return false;
        }

        DerivedSasCode = SasAndQrCrypto.DeriveSixDigitSas(_fpInit, _fpResp, nonceInit, _nonceResp);
        DerivedPairSecretHex = SasPairSecretKdf.DerivePairSecretHex(_fpInit, _fpResp, nonceInit, _nonceResp);
        sasCode = DerivedSasCode;
        return true;
    }

    public void ConfirmLocal() => LocalConfirmed = true;

    public bool AcceptRemoteConfirm(string? remoteSasCode)
    {
        if (DerivedSasCode is null || !string.Equals(remoteSasCode, DerivedSasCode, StringComparison.Ordinal))
        {
            return false;
        }
        RemoteConfirmed = true;
        return true;
    }
}

public static class SasPairSecretKdf
{
    public static string DerivePairSecretHex(
        ReadOnlySpan<byte> fpInitiator,
        ReadOnlySpan<byte> fpResponder,
        ReadOnlySpan<byte> nonceInitiator,
        ReadOnlySpan<byte> nonceResponder)
    {
        if (fpInitiator.Length != 32 || fpResponder.Length != 32 ||
            nonceInitiator.Length != 32 || nonceResponder.Length != 32)
            throw new ArgumentException("Fingerprints and nonces must be 32 bytes.");
        byte[] ikm = new byte[64];
        nonceInitiator.CopyTo(ikm.AsSpan(0, 32));
        nonceResponder.CopyTo(ikm.AsSpan(32, 32));
        byte[] salt = SHA256.HashData(Encoding.UTF8.GetBytes(
            $"coval-sas-secret-v5|{Convert.ToHexStringLower(fpInitiator)}|{Convert.ToHexStringLower(fpResponder)}"));
        byte[] secret32 = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, salt, "coval-pair-secret-v5"u8.ToArray());
        return Convert.ToHexStringLower(secret32);
    }
}

public static class QrPairingVerifier
{
    public const long DefaultQrTtlMs = 60_000;

    public static byte[] BuildSessionNonce(ReadOnlySpan<byte> scannerNonce16, ReadOnlySpan<byte> hostNonce16)
    {
        if (scannerNonce16.Length != 16 || hostNonce16.Length != 16)
        {
            throw new ArgumentException("Each QR session nonce half must be 16 bytes.");
        }
        byte[] combined = new byte[32];
        scannerNonce16.CopyTo(combined.AsSpan(0, 16));
        hostNonce16.CopyTo(combined.AsSpan(16, 16));
        return combined;
    }

    public static bool VerifyScannerTag(
        ReadOnlySpan<byte> kQr,
        ReadOnlySpan<byte> fpScanner,
        ReadOnlySpan<byte> fpHost,
        ReadOnlySpan<byte> sessionNonce32,
        ReadOnlySpan<byte> presentedTag)
    {
        if (presentedTag.Length != 32) return false;
        byte[] expected = SasAndQrCrypto.ComputeQrScannerHmac(kQr, fpScanner, fpHost, sessionNonce32);
        return CryptographicOperations.FixedTimeEquals(expected, presentedTag);
    }

    public static bool VerifyHostTag(
        ReadOnlySpan<byte> kQr,
        ReadOnlySpan<byte> fpScanner,
        ReadOnlySpan<byte> fpHost,
        ReadOnlySpan<byte> sessionNonce32,
        ReadOnlySpan<byte> presentedTag)
    {
        if (presentedTag.Length != 32) return false;
        byte[] expected = SasAndQrCrypto.ComputeQrHostHmac(kQr, fpScanner, fpHost, sessionNonce32);
        return CryptographicOperations.FixedTimeEquals(expected, presentedTag);
    }

    public static byte[] DerivePairKey(ReadOnlySpan<byte> fpA, ReadOnlySpan<byte> fpB, ReadOnlySpan<byte> sharedSecret)
    {
        if (fpA.Length != 32 || fpB.Length != 32)
        {
            throw new ArgumentException("Fingerprints must be 32 bytes.");
        }
        int cmp = fpA.SequenceCompareTo(fpB);
        ReadOnlySpan<byte> low = cmp <= 0 ? fpA : fpB;
        ReadOnlySpan<byte> high = cmp <= 0 ? fpB : fpA;
        byte[] domain = Encoding.ASCII.GetBytes("coval-pair-key-v5");
        byte[] material = new byte[domain.Length + 64 + sharedSecret.Length];
        domain.CopyTo(material, 0);
        low.CopyTo(material.AsSpan(domain.Length, 32));
        high.CopyTo(material.AsSpan(domain.Length + 32, 32));
        sharedSecret.CopyTo(material.AsSpan(domain.Length + 64));
        return SHA256.HashData(material);
    }
}
