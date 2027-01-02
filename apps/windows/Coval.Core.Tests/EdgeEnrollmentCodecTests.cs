using System.Security.Cryptography;
using System.Text;
using Coval.Core.Doorbell;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgeEnrollmentCodecTests
{
    [Fact]
    public void BuildEnrollTranscript_MatchesFrozenSpecContract()
    {
        byte[] sampleSpki = Encoding.ASCII.GetBytes("sample-spki-der-payload");
        string deviceId = EdgeEnrollmentCodec.ComputeDeviceIdFromSpki(sampleSpki);
        string nonce = "0123456789abcdef0123456789abcdef";
        long ts = 1_797_998_400_000L;

        string transcript = EdgeEnrollmentCodec.BuildEnrollTranscriptString(
            deviceId, EdgeEnrollmentCodec.AlgEs256, ts, nonce, sampleSpki);

        Assert.Equal($"coval-enroll-v5|{deviceId}|ES256|1797998400000|{nonce}|{deviceId}", transcript);
    }

    [Fact]
    public void Es256EnrollRequest_RoundTripsJsonAndVerifiesPop()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        long nowMs = 1_797_998_400_000L;
        EdgeEnrollmentRequest req = EdgeEnrollmentCodec.CreateEs256EnrollRequest(
            key, nowMs, "abcdef0123456789abcdef0123456789");

        string json = EdgeEnrollmentCodec.SerializeRequest(req);
        EdgeEnrollmentRequest? decoded = EdgeEnrollmentCodec.DeserializeRequest(json);

        Assert.NotNull(decoded);
        EdgeEnrollmentVerifyResult result = EdgeEnrollmentCodec.VerifyEnrollRequest(decoded, nowMs + 5_000L);
        Assert.True(result.IsValid);
        Assert.Equal(200, result.SuggestedHttpStatus);
        Assert.Null(result.ErrorCode);
    }

    [Fact]
    public void VerifyEnrollRequest_EnforcesSpecHttpErrorSemantics()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        long nowMs = 1_797_998_400_000L;
        EdgeEnrollmentRequest valid = EdgeEnrollmentCodec.CreateEs256EnrollRequest(key, nowMs);

        // 400: unsupported algorithm & malformed nonceHex
        EdgeEnrollmentVerifyResult badAlg = EdgeEnrollmentCodec.VerifyEnrollRequest(
            valid with { Alg = "RSA-PSS" }, nowMs);
        Assert.False(badAlg.IsValid);
        Assert.Equal(400, badAlg.SuggestedHttpStatus);

        EdgeEnrollmentVerifyResult badNonceShort = EdgeEnrollmentCodec.VerifyEnrollRequest(
            valid with { NonceHex = "abcd" }, nowMs);
        Assert.False(badNonceShort.IsValid);
        Assert.Equal(400, badNonceShort.SuggestedHttpStatus);

        EdgeEnrollmentVerifyResult badNonceUpper = EdgeEnrollmentCodec.VerifyEnrollRequest(
            valid with { NonceHex = new string('A', 32) }, nowMs);
        Assert.False(badNonceUpper.IsValid);
        Assert.Equal(400, badNonceUpper.SuggestedHttpStatus);

        // 409: positive skew, negative skew, and signed 64-bit overflow edge (long.MinValue + nowMs)
        EdgeEnrollmentVerifyResult skewedPos = EdgeEnrollmentCodec.VerifyEnrollRequest(
            valid, nowMs + 60_001L);
        Assert.False(skewedPos.IsValid);
        Assert.Equal(409, skewedPos.SuggestedHttpStatus);

        EdgeEnrollmentVerifyResult skewedNeg = EdgeEnrollmentCodec.VerifyEnrollRequest(
            valid, nowMs - 60_001L);
        Assert.False(skewedNeg.IsValid);
        Assert.Equal(409, skewedNeg.SuggestedHttpStatus);

        EdgeEnrollmentVerifyResult overflowTs = EdgeEnrollmentCodec.VerifyEnrollRequest(
            valid with { TimestampMs = unchecked(long.MinValue + nowMs) }, nowMs);
        Assert.False(overflowTs.IsValid);
        Assert.Equal(409, overflowTs.SuggestedHttpStatus);

        // 403: deviceId does not match SPKI fingerprint
        EdgeEnrollmentVerifyResult wrongId = EdgeEnrollmentCodec.VerifyEnrollRequest(
            valid with { DeviceId = new string('0', 64) }, nowMs);
        Assert.False(wrongId.IsValid);
        Assert.Equal(403, wrongId.SuggestedHttpStatus);

        // 403: tampered PoP signature
        byte[] tamperedSig = new byte[64];
        EdgeEnrollmentVerifyResult badSig = EdgeEnrollmentCodec.VerifyEnrollRequest(
            valid with { PopSignatureB64Url = EdgeEnrollmentCodec.Base64UrlEncode(tamperedSig) }, nowMs);
        Assert.False(badSig.IsValid);
        Assert.Equal(403, badSig.SuggestedHttpStatus);
    }

    [Fact]
    public void TryBase64UrlDecode_RejectsStandardBase64PaddingAndWhitespace()
    {
        Assert.False(EdgeEnrollmentCodec.TryBase64UrlDecode("ab+d", out _));
        Assert.False(EdgeEnrollmentCodec.TryBase64UrlDecode("ab/d", out _));
        Assert.False(EdgeEnrollmentCodec.TryBase64UrlDecode("YQ==", out _));
        Assert.False(EdgeEnrollmentCodec.TryBase64UrlDecode(" abcd", out _));
        Assert.False(EdgeEnrollmentCodec.TryBase64UrlDecode("ab\ncd", out _));
        Assert.True(EdgeEnrollmentCodec.TryBase64UrlDecode("YQ", out byte[] ok));
        Assert.Equal([(byte)'a'], ok);
    }

    [Fact]
    public void VerifyEnrollRequest_SupportsVariableLengthPqcMlDsaSignatures()
    {
        byte[] fakeMlDsaSpki = new byte[1952];
        RandomNumberGenerator.Fill(fakeMlDsaSpki);
        byte[] fakeMlDsaSig = new byte[3309]; // ML-DSA-65 signature length (> 64 bytes)
        RandomNumberGenerator.Fill(fakeMlDsaSig);

        string deviceId = EdgeEnrollmentCodec.ComputeDeviceIdFromSpki(fakeMlDsaSpki);
        long nowMs = 1_797_998_400_000L;
        var req = new EdgeEnrollmentRequest(
            DeviceId: deviceId,
            Alg: EdgeEnrollmentCodec.AlgMlDsa65,
            DevicePubKeyB64: EdgeEnrollmentCodec.Base64UrlEncode(fakeMlDsaSpki),
            TimestampMs: nowMs,
            NonceHex: "11111111111111111111111111111111",
            PopSignatureB64Url: EdgeEnrollmentCodec.Base64UrlEncode(fakeMlDsaSig));

        EdgeEnrollmentVerifyResult missingVerifier = EdgeEnrollmentCodec.VerifyEnrollRequest(req, nowMs);
        Assert.False(missingVerifier.IsValid);
        Assert.Equal(403, missingVerifier.SuggestedHttpStatus);
        Assert.Equal("verifier_unavailable", missingVerifier.ErrorCode);

        int observedSigLen = 0;
        EdgeEnrollmentVerifyResult ok = EdgeEnrollmentCodec.VerifyEnrollRequest(
            req,
            nowMs,
            customVerifier: (alg, spki, transcript, sig) =>
            {
                observedSigLen = sig.Length;
                return alg == EdgeEnrollmentCodec.AlgMlDsa65
                    && spki.SequenceEqual(fakeMlDsaSpki)
                    && transcript.Length > 0;
            });

        Assert.True(ok.IsValid);
        Assert.Equal(3309, observedSigLen);
    }

    [Fact]
    public void DeviceEdgeCert_RoundTripsJsonAndValidatesExpiry()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        var cert = new DeviceEdgeCert(
            DeviceId: EdgeEnrollmentCodec.ComputeDeviceIdFromSpki(spki),
            Alg: EdgeEnrollmentCodec.AlgEs256,
            DevicePubKeyB64: EdgeEnrollmentCodec.Base64UrlEncode(spki),
            IssuedAtMs: 1_000_000L,
            ExpiresAtMs: 2_000_000L,
            IssuerSigB64Url: EdgeEnrollmentCodec.Base64UrlEncode(new byte[64]));

        string json = EdgeEnrollmentCodec.SerializeCert(cert);
        DeviceEdgeCert? decoded = EdgeEnrollmentCodec.DeserializeCert(json);

        Assert.NotNull(decoded);
        Assert.True(EdgeEnrollmentCodec.ValidateCertStructure(decoded));
        Assert.False(decoded!.IsExpired(1_500_000L));
        Assert.True(decoded.IsExpired(2_000_000L));
    }

    [Fact]
    public void CreateEs256EnrollRequest_EncodesSpkiAsStandardBase64_AndVerifierAcceptsLegacyBase64Url()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        long nowMs = 1_797_998_400_000L;
        EdgeEnrollmentRequest req = EdgeEnrollmentCodec.CreateEs256EnrollRequest(key, nowMs);

        Assert.Equal(Convert.ToBase64String(spki), req.DevicePubKeyB64);
        Assert.Equal(0, req.DevicePubKeyB64.Length % 4);
        Assert.True(EdgeEnrollmentCodec.VerifyEnrollRequest(req, nowMs).IsValid);

        EdgeEnrollmentRequest legacyUrlReq = req with { DevicePubKeyB64 = EdgeEnrollmentCodec.Base64UrlEncode(spki) };
        Assert.True(EdgeEnrollmentCodec.VerifyEnrollRequest(legacyUrlReq, nowMs).IsValid);
    }
}
