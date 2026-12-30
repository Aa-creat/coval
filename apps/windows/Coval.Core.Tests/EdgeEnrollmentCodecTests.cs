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

        // 400: unsupported algorithm
        EdgeEnrollmentVerifyResult badAlg = EdgeEnrollmentCodec.VerifyEnrollRequest(
            valid with { Alg = "RSA-PSS" }, nowMs);
        Assert.False(badAlg.IsValid);
        Assert.Equal(400, badAlg.SuggestedHttpStatus);

        // 409: clock skew exceeds 60s window
        EdgeEnrollmentVerifyResult skewed = EdgeEnrollmentCodec.VerifyEnrollRequest(
            valid, nowMs + 60_001L);
        Assert.False(skewed.IsValid);
        Assert.Equal(409, skewed.SuggestedHttpStatus);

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
}
