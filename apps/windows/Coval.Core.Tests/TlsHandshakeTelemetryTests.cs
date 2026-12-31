using System.Net.Security;
using System.Security.Authentication;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class TlsHandshakeTelemetryTests
{
    [Fact]
    public void ClassifyGroup_RecognizesPqcHybridAndClassicalByIanaIdAndName()
    {
        var mlkemById = TlsHandshakeTelemetry.ClassifyGroup(null, TlsHandshakeTelemetry.GroupIdX25519MlKem768);
        Assert.Equal("X25519MLKEM768", mlkemById.CanonicalName);
        Assert.True(mlkemById.IsPqcHybrid);
        Assert.True(mlkemById.IsKnown);

        var p256Hybrid = TlsHandshakeTelemetry.ClassifyGroup("P256_MLKEM768");
        Assert.Equal("SecP256r1MLKEM768", p256Hybrid.CanonicalName);
        Assert.True(p256Hybrid.IsPqcHybrid);

        var classical = TlsHandshakeTelemetry.ClassifyGroup("x25519");
        Assert.Equal("X25519", classical.CanonicalName);
        Assert.False(classical.IsPqcHybrid);
        Assert.True(classical.IsKnown);

        var unknown = TlsHandshakeTelemetry.ClassifyGroup("   ");
        Assert.Equal(TlsHandshakeTelemetry.Unknown, unknown.CanonicalName);
        Assert.False(unknown.IsPqcHybrid);
        Assert.False(unknown.IsKnown);
    }

    [Fact]
    public void FromSslProtocol_FormatsSanitizedBlackBoxLineAndMatchesAndroidFormat()
    {
        var snap = TlsHandshakeTelemetry.FromSslProtocol(
            SslProtocols.Tls13,
            TlsCipherSuite.TLS_AES_256_GCM_SHA384,
            keyExchangeGroup: "X25519MLKEM768",
            peerDeviceId: "deadbeef1234567890abcdef");

        Assert.True(snap.IsTls13);
        Assert.True(snap.IsPqcHybrid);
        Assert.Equal("TLSv1.3", snap.Protocol);
        Assert.Equal("X25519MLKEM768", snap.KeyExchangeGroup);
        Assert.Equal("DEAD-BEEF", snap.PeerShortFingerprint);
        TlsHandshakeTelemetry.EnsureTls13(snap);

        string line = TlsHandshakeTelemetry.FormatBlackBoxLine(snap, "client\r\ninjected=1");
        Assert.DoesNotContain("\r", line);
        Assert.DoesNotContain("\n", line);
        Assert.Equal(
            "tls_handshake role=clientinjected1 tls=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384 " +
            "group=X25519MLKEM768 pqc_hybrid=true peer=DEAD-BEEF",
            line);
    }

    [Fact]
    public void EnsureTls13_RejectsTls12DowngradeAndMarksNonHybrid()
    {
        var downgraded = TlsHandshakeTelemetry.FromSslProtocol(
            SslProtocols.Tls12,
            TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            keyExchangeGroup: "X25519MLKEM768",
            peerDeviceId: null);

        Assert.False(downgraded.IsTls13);
        Assert.False(downgraded.IsPqcHybrid);
        Assert.Null(downgraded.PeerShortFingerprint);
        Assert.Throws<InvalidOperationException>(() => TlsHandshakeTelemetry.EnsureTls13(downgraded));
    }
}
