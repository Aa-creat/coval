using System.Security.Cryptography;
using System.Text;
using Coval.Core.Doorbell;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgeDeviceAuthSignerTests
{
    [Fact]
    public void SignAndVerify_Es256Roundtrip_SucceedsAndPopulatesHeaders()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        byte[] body = Encoding.UTF8.GetBytes("""{"target":"abc"}""");
        long nowMs = 1_750_000_000_000L;

        EdgeDeviceRequestHeaders headers = EdgeDeviceAuthSigner.SignEs256(
            key, "POST", "/v1/wake", body, nowMs, "0123456789abcdef0123456789abcdef");

        Assert.Equal(EdgeEnrollmentCodec.AlgEs256, headers.Alg);
        Assert.Equal(EdgeEnrollmentCodec.ComputeDeviceIdFromSpki(spki), headers.DeviceId);
        Assert.Equal(5, headers.ToHeaderDictionary().Count);

        EdgeDeviceAuthVerifyResult ok = EdgeDeviceAuthSigner.Verify(headers, "POST", "/v1/wake", body, spki, nowMs + 5_000);
        Assert.True(ok.IsValid);
        Assert.Null(ok.ErrorCode);
    }

    [Fact]
    public void Verify_RejectsTamperedMethodPathBodySkewOverflowNonCanonicalB64AndDeviceMismatch()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        byte[] body = Encoding.UTF8.GetBytes("payload");
        long nowMs = 1_750_000_000_000L;

        EdgeDeviceRequestHeaders headers = EdgeDeviceAuthSigner.SignEs256(key, "POST", "/v1/signal/abc", body, nowMs);

        Assert.Equal("invalid_signature", EdgeDeviceAuthSigner.Verify(headers, "GET", "/v1/signal/abc", body, spki, nowMs).ErrorCode);
        Assert.Equal("invalid_signature", EdgeDeviceAuthSigner.Verify(headers, "POST", "/v1/signal/def", body, spki, nowMs).ErrorCode);
        Assert.Equal("invalid_signature", EdgeDeviceAuthSigner.Verify(headers, "POST", "/v1/signal/abc", Encoding.UTF8.GetBytes("tampered"), spki, nowMs).ErrorCode);
        Assert.Equal("timestamp_out_of_window", EdgeDeviceAuthSigner.Verify(headers, "POST", "/v1/signal/abc", body, spki, nowMs + 400_000).ErrorCode);
        Assert.Equal("timestamp_out_of_window", EdgeDeviceAuthSigner.Verify(headers, "POST", "/v1/signal/abc", body, spki, nowMs, maxClockSkewMs: -1).ErrorCode);
        Assert.Equal("timestamp_out_of_window", EdgeDeviceAuthSigner.Verify(headers, "POST", "/v1/signal/abc", body, spki, long.MinValue).ErrorCode);
        Assert.Equal("device_id_mismatch", EdgeDeviceAuthSigner.Verify(headers, "POST", "/v1/signal/abc", body, otherKey.ExportSubjectPublicKeyInfo(), nowMs).ErrorCode);
        // RFC 4648 §3.5: non-canonical Base64Url ("AB" has non-zero unused trailing bits vs canonical "AA").
        Assert.Equal("invalid_signature_encoding", EdgeDeviceAuthSigner.Verify(headers with { SignatureB64Url = "AB" }, "POST", "/v1/signal/abc", body, spki, nowMs).ErrorCode);
    }

    [Fact]
    public void BuildCanonicalString_RejectsInvalidAndPercentEncodedPathsAndUppercaseNonce()
    {
        string deviceId = new('a', 64);
        string validNonce = "0123456789abcdef0123456789abcdef";

        string canonical = EdgeDeviceAuthSigner.BuildCanonicalString(
            "GET", "/v1/turn-credentials", deviceId, EdgeEnrollmentCodec.AlgEs256, 1_750_000_000_000L, validNonce, ReadOnlySpan<byte>.Empty);
        Assert.EndsWith("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", canonical, StringComparison.Ordinal);

        Assert.Throws<ArgumentException>(() => EdgeDeviceAuthSigner.BuildCanonicalString("GET", "/v1/../wake", deviceId, "ES256", 1000, validNonce, ReadOnlySpan<byte>.Empty));
        Assert.Throws<ArgumentException>(() => EdgeDeviceAuthSigner.BuildCanonicalString("GET", "/v1/%2e%2e/wake", deviceId, "ES256", 1000, validNonce, ReadOnlySpan<byte>.Empty));
        Assert.Throws<ArgumentException>(() => EdgeDeviceAuthSigner.BuildCanonicalString("GET", "/v1/%2Fwake", deviceId, "ES256", 1000, validNonce, ReadOnlySpan<byte>.Empty));
        Assert.Throws<ArgumentException>(() => EdgeDeviceAuthSigner.BuildCanonicalString("GET", "/v1/%5cwake", deviceId, "ES256", 1000, validNonce, ReadOnlySpan<byte>.Empty));
        Assert.Throws<ArgumentException>(() => EdgeDeviceAuthSigner.BuildCanonicalString("GET", "/v1/wake%2", deviceId, "ES256", 1000, validNonce, ReadOnlySpan<byte>.Empty));
        Assert.Throws<ArgumentException>(() => EdgeDeviceAuthSigner.BuildCanonicalString("GET", "/v1/wake%ZZ", deviceId, "ES256", 1000, validNonce, ReadOnlySpan<byte>.Empty));
        Assert.Throws<ArgumentException>(() => EdgeDeviceAuthSigner.BuildCanonicalString("GET", "/v1/wake?a=1", deviceId, "ES256", 1000, validNonce, ReadOnlySpan<byte>.Empty));
        Assert.Throws<ArgumentException>(() => EdgeDeviceAuthSigner.BuildCanonicalString("GET", "/v1/wake\r\nX: 1", deviceId, "ES256", 1000, validNonce, ReadOnlySpan<byte>.Empty));
        Assert.Throws<ArgumentException>(() => EdgeDeviceAuthSigner.BuildCanonicalString("GET", "/v1/wake", deviceId, "ES256", 1000, validNonce.ToUpperInvariant(), ReadOnlySpan<byte>.Empty));
    }

    [Fact]
    public void Verify_DispatchesVariableLengthMlDsa65ToPqcVerifier()
    {
        byte[] fakeSpki = [1, 2, 3, 4, 5, 6, 7, 8];
        string deviceId = EdgeEnrollmentCodec.ComputeDeviceIdFromSpki(fakeSpki);
        string sigB64Url = Convert.ToBase64String(new byte[3309]).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        long nowMs = 1_750_000_000_000L;
        var headers = new EdgeDeviceRequestHeaders(
            deviceId, EdgeEnrollmentCodec.AlgMlDsa65, nowMs, "abcdef0123456789abcdef0123456789", sigB64Url);

        Assert.Equal("pqc_verifier_unavailable", EdgeDeviceAuthSigner.Verify(headers, "POST", "/v1/wake", ReadOnlySpan<byte>.Empty, fakeSpki, nowMs).ErrorCode);

        EdgeDeviceAuthVerifyResult ok = EdgeDeviceAuthSigner.Verify(
            headers,
            "POST",
            "/v1/wake",
            ReadOnlySpan<byte>.Empty,
            fakeSpki,
            nowMs,
            pqcVerifier: (alg, _, _, sig) => alg == EdgeEnrollmentCodec.AlgMlDsa65 && sig.Length == 3309);
        Assert.True(ok.IsValid);
    }
}
