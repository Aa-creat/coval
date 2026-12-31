using System.Security.Cryptography;
using Coval.Core.Security;

namespace Coval.Core.Doorbell;

public sealed record QuickPairPqcKeyPair(byte[] PublicKey, byte[] PrivateKey);

public sealed record QuickPairPqcEncapsulation(byte[] Ciphertext, byte[] SharedSecret);

/// <summary>
/// Pluggable ML-KEM-768 provider for hybrid <c>X25519MLKEM768</c> quick pairing (#173, #133).
/// </summary>
public interface IQuickPairPqcKem
{
    QuickPairPqcKeyPair GenerateKeyPair();
    QuickPairPqcEncapsulation Encapsulate(ReadOnlySpan<byte> peerPublicKey);
    byte[] Decapsulate(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> ciphertext);
}

/// <summary>
/// Concrete <see cref="IQuickPairKeyExchange"/> implementation backed by constant-time
/// <see cref="X25519Primitive"/> and <see cref="QuickPairKeyDerivation"/>, with optional
/// <see cref="IQuickPairPqcKem"/> hybrid ML-KEM-768 agility (#173, #133).
/// </summary>
public sealed class X25519QuickPairKeyExchange : IQuickPairKeyExchange, IDisposable
{
    private readonly IQuickPairPqcKem? _pqcKem;
    private readonly Func<byte[]> _x25519KeyGen;
    private byte[]? _pendingX25519Priv;
    private byte[]? _pendingPqcPriv;
    private string? _pendingOfferPubB64;
    private string? _pendingAlg;
    private bool _disposed;

    public X25519QuickPairKeyExchange(
        IQuickPairPqcKem? pqcKem = null,
        Func<byte[]>? x25519KeyGen = null)
    {
        _pqcKem = pqcKem;
        _x25519KeyGen = x25519KeyGen ?? X25519Primitive.GeneratePrivateKey;
    }

    public QuickPairInitiatorOffer CreateOffer(string alg)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ClearPendingOffer();

        byte[] xPriv = _x25519KeyGen();
        if (xPriv.Length != X25519Primitive.KeySizeBytes)
        {
            CryptographicOperations.ZeroMemory(xPriv);
            throw new CryptographicException("Generated X25519 private key must be 32 bytes.");
        }

        byte[] xPub = X25519Primitive.DerivePublicKey(xPriv);
        if (string.Equals(alg, QuickPairKeyDerivation.AlgX25519, StringComparison.Ordinal))
        {
            string pubB64 = Base64UrlEncode(xPub);
            _pendingX25519Priv = xPriv;
            _pendingOfferPubB64 = pubB64;
            _pendingAlg = alg;
            return new QuickPairInitiatorOffer(pubB64);
        }

        if (string.Equals(alg, QuickPairKeyDerivation.AlgX25519MlKem768, StringComparison.Ordinal))
        {
            if (_pqcKem is null)
            {
                CryptographicOperations.ZeroMemory(xPriv);
                throw new NotSupportedException("X25519MLKEM768 requires an IQuickPairPqcKem provider.");
            }
            QuickPairPqcKeyPair pqc = _pqcKem.GenerateKeyPair();
            byte[] combinedPub = new byte[X25519Primitive.KeySizeBytes + pqc.PublicKey.Length];
            xPub.CopyTo(combinedPub, 0);
            pqc.PublicKey.CopyTo(combinedPub, X25519Primitive.KeySizeBytes);
            string pubB64 = Base64UrlEncode(combinedPub);
            _pendingX25519Priv = xPriv;
            _pendingPqcPriv = pqc.PrivateKey;
            _pendingOfferPubB64 = pubB64;
            _pendingAlg = alg;
            return new QuickPairInitiatorOffer(pubB64);
        }

        CryptographicOperations.ZeroMemory(xPriv);
        throw new ArgumentException($"Unsupported quick-pair algorithm: {alg}", nameof(alg));
    }

    public string CompleteInitiator(
        string requestId,
        string alg,
        string localDeviceId,
        string peerDeviceId,
        string responderEphemeralPubKeyB64,
        string? kemCiphertextB64)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_pendingX25519Priv is null || _pendingOfferPubB64 is null || _pendingAlg is null)
            throw new InvalidOperationException("No active quick-pair initiator offer.");

        byte[] xPriv = _pendingX25519Priv;
        byte[]? pqcPriv = _pendingPqcPriv;
        string callerPubB64 = _pendingOfferPubB64;
        string expectedAlg = _pendingAlg;
        _pendingX25519Priv = null;
        _pendingPqcPriv = null;
        _pendingOfferPubB64 = null;
        _pendingAlg = null;

        byte[]? classicalSecret = null;
        byte[]? pqcSecret = null;
        try
        {
            if (!string.Equals(alg, expectedAlg, StringComparison.Ordinal))
                throw new ArgumentException($"Algorithm mismatch: expected {expectedAlg}, got {alg}.", nameof(alg));

            byte[] responderPub = Base64UrlDecode(responderEphemeralPubKeyB64, nameof(responderEphemeralPubKeyB64));
            if (responderPub.Length != X25519Primitive.KeySizeBytes)
                throw new ArgumentException("Responder ephemeral X25519 public key must be 32 bytes.", nameof(responderEphemeralPubKeyB64));

            classicalSecret = X25519Primitive.ScalarMult(xPriv, responderPub);

            if (string.Equals(alg, QuickPairKeyDerivation.AlgX25519MlKem768, StringComparison.Ordinal))
            {
                if (_pqcKem is null || pqcPriv is null)
                    throw new NotSupportedException("X25519MLKEM768 requires an IQuickPairPqcKem provider.");
                if (string.IsNullOrWhiteSpace(kemCiphertextB64))
                    throw new ArgumentException("kemCiphertextB64 is required for X25519MLKEM768.", nameof(kemCiphertextB64));
                byte[] kemCt = Base64UrlDecode(kemCiphertextB64, nameof(kemCiphertextB64));
                pqcSecret = _pqcKem.Decapsulate(pqcPriv, kemCt);
            }
            else if (kemCiphertextB64 is not null)
            {
                throw new ArgumentException("kemCiphertextB64 must be null for classical X25519.", nameof(kemCiphertextB64));
            }

            var transcript = new QuickPairTranscriptInput(
                RequestId: requestId,
                CallerDeviceId: localDeviceId,
                TargetDeviceId: peerDeviceId,
                Alg: alg,
                CallerEphemeralPubKeyB64: callerPubB64,
                ResponderEphemeralPubKeyB64: responderEphemeralPubKeyB64.Trim(),
                KemCiphertextB64: kemCiphertextB64?.Trim());

            return QuickPairKeyDerivation.DerivePairSecretHex(
                transcript,
                classicalSecret,
                pqcSecret is null ? default : pqcSecret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(xPriv);
            if (pqcPriv is not null) CryptographicOperations.ZeroMemory(pqcPriv);
            if (classicalSecret is not null) CryptographicOperations.ZeroMemory(classicalSecret);
            if (pqcSecret is not null) CryptographicOperations.ZeroMemory(pqcSecret);
        }
    }

    public QuickPairResponderAnswer Respond(
        string requestId,
        string alg,
        string callerDeviceId,
        string localDeviceId,
        string callerEphemeralPubKeyB64)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        byte[] callerCombined = Base64UrlDecode(callerEphemeralPubKeyB64, nameof(callerEphemeralPubKeyB64));
        byte[] xPriv = _x25519KeyGen();
        if (xPriv.Length != X25519Primitive.KeySizeBytes)
        {
            CryptographicOperations.ZeroMemory(xPriv);
            throw new CryptographicException("Generated X25519 private key must be 32 bytes.");
        }

        byte[]? classicalSecret = null;
        byte[]? pqcSecret = null;
        try
        {
            byte[] responderPub = X25519Primitive.DerivePublicKey(xPriv);
            string responderPubB64 = Base64UrlEncode(responderPub);
            string? kemCtB64 = null;

            if (string.Equals(alg, QuickPairKeyDerivation.AlgX25519, StringComparison.Ordinal))
            {
                if (callerCombined.Length != X25519Primitive.KeySizeBytes)
                    throw new ArgumentException("Caller X25519 public key must be 32 bytes.", nameof(callerEphemeralPubKeyB64));
                classicalSecret = X25519Primitive.ScalarMult(xPriv, callerCombined);
            }
            else if (string.Equals(alg, QuickPairKeyDerivation.AlgX25519MlKem768, StringComparison.Ordinal))
            {
                if (_pqcKem is null)
                    throw new NotSupportedException("X25519MLKEM768 requires an IQuickPairPqcKem provider.");
                if (callerCombined.Length <= X25519Primitive.KeySizeBytes)
                    throw new ArgumentException("Hybrid caller public key must include X25519 + ML-KEM public key.", nameof(callerEphemeralPubKeyB64));

                classicalSecret = X25519Primitive.ScalarMult(
                    xPriv,
                    callerCombined.AsSpan(0, X25519Primitive.KeySizeBytes));
                QuickPairPqcEncapsulation encap = _pqcKem.Encapsulate(
                    callerCombined.AsSpan(X25519Primitive.KeySizeBytes));
                pqcSecret = encap.SharedSecret;
                kemCtB64 = Base64UrlEncode(encap.Ciphertext);
            }
            else
            {
                throw new ArgumentException($"Unsupported quick-pair algorithm: {alg}", nameof(alg));
            }

            var transcript = new QuickPairTranscriptInput(
                RequestId: requestId,
                CallerDeviceId: callerDeviceId,
                TargetDeviceId: localDeviceId,
                Alg: alg,
                CallerEphemeralPubKeyB64: callerEphemeralPubKeyB64.Trim(),
                ResponderEphemeralPubKeyB64: responderPubB64,
                KemCiphertextB64: kemCtB64);

            string pairSecretHex = QuickPairKeyDerivation.DerivePairSecretHex(
                transcript,
                classicalSecret,
                pqcSecret is null ? default : pqcSecret);

            return new QuickPairResponderAnswer(responderPubB64, kemCtB64, pairSecretHex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(xPriv);
            if (classicalSecret is not null) CryptographicOperations.ZeroMemory(classicalSecret);
            if (pqcSecret is not null) CryptographicOperations.ZeroMemory(pqcSecret);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        ClearPendingOffer();
    }

    private void ClearPendingOffer()
    {
        if (_pendingX25519Priv is not null)
        {
            CryptographicOperations.ZeroMemory(_pendingX25519Priv);
            _pendingX25519Priv = null;
        }
        if (_pendingPqcPriv is not null)
        {
            CryptographicOperations.ZeroMemory(_pendingPqcPriv);
            _pendingPqcPriv = null;
        }
        _pendingOfferPubB64 = null;
        _pendingAlg = null;
    }

    private static string Base64UrlEncode(ReadOnlySpan<byte> bytes)
        => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string value, string paramName)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new ArgumentException($"{paramName} must not be empty.", paramName);
        string trimmed = value.Trim();
        foreach (char c in trimmed)
        {
            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c is '-' or '_';
            if (!ok)
                throw new ArgumentException($"{paramName} must be unpadded base64url.", paramName);
        }
        string padded = trimmed.Replace('-', '+').Replace('_', '/');
        padded = (padded.Length % 4) switch
        {
            0 => padded,
            2 => padded + "==",
            3 => padded + "=",
            _ => throw new ArgumentException($"{paramName} has invalid base64url length.", paramName)
        };
        return Convert.FromBase64String(padded);
    }
}
