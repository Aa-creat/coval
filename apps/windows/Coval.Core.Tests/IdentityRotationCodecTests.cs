using System.Security.Cryptography;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class IdentityRotationCodecTests
{
    private const string ValidNonce = "0123456789abcdef0123456789abcdef";

    [Fact]
    public void CreateAndVerify_Es256ToEs256_RoundTripsAndPasses()
    {
        using ECDsa oldKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa newKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        long nowMs = 1_767_000_000_000L;

        IdentityRotationPayload payload = IdentityRotationCodec.CreateSignedEs256Rotation(oldKey, newKey, nowMs, ValidNonce);
        string json = IdentityRotationCodec.ToJson(payload);
        IdentityRotationPayload? decoded = IdentityRotationCodec.FromJson(json);

        Assert.NotNull(decoded);
        IdentityRotationVerificationResult res = IdentityRotationCodec.Verify(
            decoded!,
            oldKey.ExportSubjectPublicKeyInfo(),
            nowMs + 5_000L);

        Assert.True(res.IsValid);
        Assert.Null(res.ErrorCode);
        Assert.Equal(payload.OldDeviceId, res.OldDeviceId);
        Assert.Equal(payload.NewDeviceId, res.NewDeviceId);
        Assert.Equal(IdentityRotationCodec.AlgEs256, res.NewAlg);
    }

    [Fact]
    public void Verify_Es256ToMlDsa65VariableLengthSig_PassesWithCustomVerifier()
    {
        using ECDsa oldKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] oldSpki = oldKey.ExportSubjectPublicKeyInfo();
        string oldId = IdentityRotationCodec.ComputeDeviceId(oldSpki);

        byte[] pqcSpki = new byte[1952];
        RandomNumberGenerator.Fill(pqcSpki);
        string newId = IdentityRotationCodec.ComputeDeviceId(pqcSpki);
        string newSpkiB64 = IdentityRotationCodec.EncodeBase64Url(pqcSpki);

        long nowMs = 1_767_000_000_000L;
        byte[] msg = IdentityRotationCodec.BuildCanonicalMessage(
            oldId, newId, IdentityRotationCodec.AlgEs256, IdentityRotationCodec.AlgMlDsa65, newSpkiB64, nowMs, ValidNonce);
        byte[] oldSig = oldKey.SignData(msg, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        byte[] pqcSig = new byte[3309];
        RandomNumberGenerator.Fill(pqcSig);

        var payload = new IdentityRotationPayload(
            oldId,
            newId,
            IdentityRotationCodec.AlgEs256,
            IdentityRotationCodec.AlgMlDsa65,
            newSpkiB64,
            nowMs,
            ValidNonce,
            IdentityRotationCodec.EncodeBase64Url(oldSig),
            IdentityRotationCodec.EncodeBase64Url(pqcSig));

        // Without custom verifier, PQC new-key PoP must be rejected.
        IdentityRotationVerificationResult missingVerifier = IdentityRotationCodec.Verify(payload, oldSpki, nowMs);
        Assert.False(missingVerifier.IsValid);
        Assert.Equal("new_key_pop_failed", missingVerifier.ErrorCode);

        // With custom verifier matching ML-DSA-65 and 3309-byte sig, verification succeeds.
        IdentityRotationVerificationResult ok = IdentityRotationCodec.Verify(
            payload,
            oldSpki,
            nowMs,
            customVerifier: (alg, spki, m, sig) =>
                alg == IdentityRotationCodec.AlgMlDsa65 && spki.SequenceEqual(pqcSpki) && m.SequenceEqual(msg) && sig.SequenceEqual(pqcSig));
        Assert.True(ok.IsValid);
        Assert.Equal(IdentityRotationCodec.AlgMlDsa65, ok.NewAlg);
    }

    [Fact]
    public void Verify_RejectsClockSkewOverflowAndNegativeSkew()
    {
        using ECDsa oldKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa newKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] oldSpki = oldKey.ExportSubjectPublicKeyInfo();

        IdentityRotationPayload minPayload = IdentityRotationCodec.CreateSignedEs256Rotation(oldKey, newKey, long.MinValue, ValidNonce);
        IdentityRotationVerificationResult overflowRes = IdentityRotationCodec.Verify(minPayload, oldSpki, 1_000L);
        Assert.False(overflowRes.IsValid);
        Assert.Equal("clock_skew_exceeded", overflowRes.ErrorCode);

        IdentityRotationPayload futurePayload = IdentityRotationCodec.CreateSignedEs256Rotation(oldKey, newKey, 2_000_000L, ValidNonce);
        IdentityRotationVerificationResult futureRes = IdentityRotationCodec.Verify(futurePayload, oldSpki, 1_000_000L, maxSkewMs: 300_000L);
        Assert.False(futureRes.IsValid);
        Assert.Equal("clock_skew_exceeded", futureRes.ErrorCode);

        IdentityRotationPayload valid = IdentityRotationCodec.CreateSignedEs256Rotation(oldKey, newKey, 1_000_000L, ValidNonce);
        IdentityRotationVerificationResult negativeSkewRes = IdentityRotationCodec.Verify(valid, oldSpki, 1_000_000L, maxSkewMs: -1L);
        Assert.False(negativeSkewRes.IsValid);
        Assert.Equal("invalid_skew_window", negativeSkewRes.ErrorCode);
    }

    [Fact]
    public void Verify_RejectsSelfRotationSpkiMismatchAndNonCanonicalBase64Url()
    {
        using ECDsa oldKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa newKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] oldSpki = oldKey.ExportSubjectPublicKeyInfo();
        long nowMs = 1_767_000_000_000L;

        Assert.Throws<ArgumentException>(() => IdentityRotationCodec.CreateSignedEs256Rotation(oldKey, oldKey, nowMs, ValidNonce));
        Assert.Throws<ArgumentException>(() => IdentityRotationCodec.CreateSignedEs256Rotation(oldKey, newKey, nowMs, ValidNonce.ToUpperInvariant()));

        IdentityRotationPayload valid = IdentityRotationCodec.CreateSignedEs256Rotation(oldKey, newKey, nowMs, ValidNonce);

        IdentityRotationVerificationResult sameId = IdentityRotationCodec.Verify(valid with { NewDeviceId = valid.OldDeviceId }, oldSpki, nowMs);
        Assert.Equal("same_device_id", sameId.ErrorCode);

        IdentityRotationVerificationResult badOldAlg = IdentityRotationCodec.Verify(valid with { OldAlg = "RS256" }, oldSpki, nowMs);
        Assert.Equal("unsupported_alg", badOldAlg.ErrorCode);

        IdentityRotationVerificationResult badNewAlg = IdentityRotationCodec.Verify(valid with { NewAlg = "RS256" }, oldSpki, nowMs);
        Assert.Equal("unsupported_alg", badNewAlg.ErrorCode);

        IdentityRotationVerificationResult wrongNewSpki = IdentityRotationCodec.Verify(
            valid with { NewSpkiBase64Url = IdentityRotationCodec.EncodeBase64Url(oldSpki) }, oldSpki, nowMs);
        Assert.Equal("new_spki_mismatch", wrongNewSpki.ErrorCode);

        IdentityRotationVerificationResult badBase64 = IdentityRotationCodec.Verify(valid with { EndorsementSigBase64Url = valid.EndorsementSigBase64Url + "=" }, oldSpki, nowMs);
        Assert.Equal("invalid_endorsement_sig", badBase64.ErrorCode);

        IdentityRotationVerificationResult badNonce = IdentityRotationCodec.Verify(valid with { NonceHex = "short" }, oldSpki, nowMs);
        Assert.Equal("invalid_nonce", badNonce.ErrorCode);

        IdentityRotationVerificationResult upperNonce = IdentityRotationCodec.Verify(valid with { NonceHex = ValidNonce.ToUpperInvariant() }, oldSpki, nowMs);
        Assert.Equal("invalid_nonce", upperNonce.ErrorCode);

        IdentityRotationVerificationResult wrongOldSpki = IdentityRotationCodec.Verify(valid, newKey.ExportSubjectPublicKeyInfo(), nowMs);
        Assert.Equal("old_spki_mismatch", wrongOldSpki.ErrorCode);

        // Malformed JSON returns null instead of throwing JsonException.
        Assert.Null(IdentityRotationCodec.FromJson("{not-valid-json"));

        // RFC 4648 §3.5: non-zero unused trailing bits in Base64Url ("AB" vs canonical "AA") must be rejected.
        Assert.True(IdentityRotationCodec.TryDecodeBase64UrlStrict("AA", out byte[] canonicalBytes));
        Assert.Single(canonicalBytes);
        Assert.False(IdentityRotationCodec.TryDecodeBase64UrlStrict("AB", out byte[] rejectedBytes));
        Assert.Empty(rejectedBytes);
    }
}
