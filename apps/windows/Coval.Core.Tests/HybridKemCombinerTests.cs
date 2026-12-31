using System.Text;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class HybridKemCombinerTests
{
    private const string KatHybridHex = "2b08bf183b5ef8c9be737715c7bc7cd4f5da343006fd9453023e480f2253517d";
    private const string KatClassicalHex = "2c626771314f799404fc3a16870a5e853dec84613e5a88247f1424b056b51415";

    private static byte[] SequentialBytes(int start, int length)
    {
        byte[] buf = new byte[length];
        for (int i = 0; i < length; i++) buf[i] = (byte)(start + i);
        return buf;
    }

    [Fact]
    public void Combine_MatchesPinnedCrossPlatformKatVectors()
    {
        byte[] classical = SequentialBytes(1, 32);
        byte[] pqc = SequentialBytes(33, 32);
        byte[] ctx = Encoding.UTF8.GetBytes("coval-session-kat-v1");

        byte[] hybridOut = HybridKemCombiner.Combine(HybridKemSuites.X25519MlKem768, classical, pqc, ctx);
        Assert.Equal(KatHybridHex, Convert.ToHexStringLower(hybridOut));

        byte[] classicalOut = HybridKemCombiner.Combine(HybridKemSuites.X25519, classical, ReadOnlySpan<byte>.Empty, ctx);
        Assert.Equal(KatClassicalHex, Convert.ToHexStringLower(classicalOut));
    }

    [Fact]
    public void Combine_DomainSeparatesSuitesAndContext()
    {
        byte[] classical = SequentialBytes(1, 32);
        byte[] pqc = SequentialBytes(33, 32);
        byte[] ctx1 = Encoding.UTF8.GetBytes("ctx-a");
        byte[] ctx2 = Encoding.UTF8.GetBytes("ctx-b");

        byte[] a = HybridKemCombiner.Combine(HybridKemSuites.X25519MlKem768, classical, pqc, ctx1);
        byte[] b = HybridKemCombiner.Combine(HybridKemSuites.P256MlKem768, classical, pqc, ctx1);
        byte[] c = HybridKemCombiner.Combine(HybridKemSuites.X25519MlKem768, classical, pqc, ctx2);

        Assert.NotEqual(a, b);
        Assert.NotEqual(a, c);
    }

    [Fact]
    public void Combine_RejectsAllZeroSecretsInvalidLengthsAndSuiteMismatch()
    {
        byte[] valid = SequentialBytes(1, 32);
        byte[] zeros = new byte[32];
        byte[] ctx = Encoding.UTF8.GetBytes("ctx");

        Assert.Throws<ArgumentException>(() => HybridKemCombiner.Combine("UNKNOWN", valid, valid, ctx));
        Assert.Throws<ArgumentException>(() => HybridKemCombiner.Combine(HybridKemSuites.X25519MlKem768, zeros, valid, ctx));
        Assert.Throws<ArgumentException>(() => HybridKemCombiner.Combine(HybridKemSuites.X25519MlKem768, valid, zeros, ctx));
        Assert.Throws<ArgumentException>(() => HybridKemCombiner.Combine(HybridKemSuites.X25519MlKem768, valid, ReadOnlySpan<byte>.Empty, ctx));
        Assert.Throws<ArgumentException>(() => HybridKemCombiner.Combine(HybridKemSuites.X25519, valid, valid, ctx));
        Assert.Throws<ArgumentOutOfRangeException>(() => HybridKemCombiner.Combine(HybridKemSuites.X25519, valid, ReadOnlySpan<byte>.Empty, ctx, outputLength: 8));
    }

    [Fact]
    public void Negotiator_PrefersHybridPqcAndFallsBackCleanly()
    {
        Assert.Equal(
            HybridKemSuites.X25519MlKem768,
            HybridKemNegotiator.Negotiate(
                [HybridKemSuites.P256, HybridKemSuites.X25519MlKem768],
                [HybridKemSuites.X25519, HybridKemSuites.X25519MlKem768]));

        Assert.Equal(
            HybridKemSuites.X25519,
            HybridKemNegotiator.Negotiate(
                [HybridKemSuites.X25519MlKem768, HybridKemSuites.X25519],
                [HybridKemSuites.P256, HybridKemSuites.X25519]));

        Assert.Null(HybridKemNegotiator.Negotiate([HybridKemSuites.X25519MlKem768], [HybridKemSuites.P256]));
    }
}
