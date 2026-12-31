using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class QuickPairKeyDerivationTests
{
    private const string ReqId = "0123456789abcdef0123456789abcdef";
    private const string CallerId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string TargetId = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private static readonly string CallerPub = new('A', 43);
    private static readonly string ResponderPub = new('B', 43);
    private static readonly string KemCt = new('C', 64);

    // Cross-platform golden vectors verified identically on Android QuickPairKeyDerivationTest.
    private const string GoldenX25519Hex = "02ef7a951aaffc37b3f56d38f04c8e2fe7e2ee7bb87fd1ff0ce5469f26ff99de";
    private const string GoldenHybridHex = "0a0eefa2bea4271e65b60563e68dd95461f9649934b3229532df4aca155a4a00";

    private static byte[] SeqBytes(byte start)
    {
        byte[] b = new byte[32];
        for (int i = 0; i < 32; i++) b[i] = (byte)(start + i);
        return b;
    }

    [Fact]
    public void DerivePairSecretHex_X25519_MatchesGoldenVectorAndIsRoleBound()
    {
        byte[] classical = SeqBytes(1);
        var input = new QuickPairTranscriptInput(ReqId, CallerId, TargetId, QuickPairKeyDerivation.AlgX25519, CallerPub, ResponderPub);

        string hex1 = QuickPairKeyDerivation.DerivePairSecretHex(input, classical);
        string hex2 = QuickPairKeyDerivation.DerivePairSecretHex(input with { RequestId = ReqId.ToUpperInvariant() }, classical);
        string swappedRole = QuickPairKeyDerivation.DerivePairSecretHex(
            input with { CallerDeviceId = TargetId, TargetDeviceId = CallerId },
            classical);

        Assert.Equal(GoldenX25519Hex, hex1);
        Assert.Equal(hex1, hex2);
        Assert.NotEqual(hex1, swappedRole);
    }

    [Fact]
    public void DerivePairSecretHex_HybridMlKem768_MatchesGoldenVectorAndBindsCiphertext()
    {
        byte[] classical = SeqBytes(1);
        byte[] pqc = SeqBytes(0x41);
        var input = new QuickPairTranscriptInput(
            ReqId, CallerId, TargetId, QuickPairKeyDerivation.AlgX25519MlKem768, CallerPub, ResponderPub, KemCt);

        string hexHybrid = QuickPairKeyDerivation.DerivePairSecretHex(input, classical, pqc);
        string hexDiffCt = QuickPairKeyDerivation.DerivePairSecretHex(input with { KemCiphertextB64 = new string('D', 64) }, classical, pqc);

        Assert.Equal(GoldenHybridHex, hexHybrid);
        Assert.NotEqual(hexHybrid, hexDiffCt);
        Assert.NotEqual(GoldenX25519Hex, hexHybrid);
    }

    [Fact]
    public void RejectsInvalidInputsSelfPairAndAlgMismatches()
    {
        byte[] classical = SeqBytes(1);
        byte[] pqc = SeqBytes(0x41);

        Assert.Throws<ArgumentNullException>(() => QuickPairKeyDerivation.DerivePairSecretHex(null!, classical));
        Assert.Throws<ArgumentException>(() => QuickPairKeyDerivation.DerivePairSecretHex(
            new QuickPairTranscriptInput("short", CallerId, TargetId, QuickPairKeyDerivation.AlgX25519, CallerPub, ResponderPub), classical));
        Assert.Throws<ArgumentException>(() => QuickPairKeyDerivation.DerivePairSecretHex(
            new QuickPairTranscriptInput(ReqId, "abcd", TargetId, QuickPairKeyDerivation.AlgX25519, CallerPub, ResponderPub), classical));
        Assert.Throws<ArgumentException>(() => QuickPairKeyDerivation.DerivePairSecretHex(
            new QuickPairTranscriptInput(ReqId, CallerId, "ef01", QuickPairKeyDerivation.AlgX25519, CallerPub, ResponderPub), classical));
        Assert.Throws<ArgumentException>(() => QuickPairKeyDerivation.DerivePairSecretHex(
            new QuickPairTranscriptInput(ReqId, CallerId, CallerId, QuickPairKeyDerivation.AlgX25519, CallerPub, ResponderPub), classical));
        Assert.Throws<ArgumentException>(() => QuickPairKeyDerivation.DerivePairSecretHex(
            new QuickPairTranscriptInput(ReqId, CallerId, TargetId, "P256", CallerPub, ResponderPub), classical));
        Assert.Throws<ArgumentException>(() => QuickPairKeyDerivation.DerivePairSecretHex(
            new QuickPairTranscriptInput(ReqId, CallerId, TargetId, QuickPairKeyDerivation.AlgX25519, CallerPub + "==", ResponderPub), classical));
        Assert.Throws<ArgumentException>(() => QuickPairKeyDerivation.DerivePairSecretHex(
            new QuickPairTranscriptInput(ReqId, CallerId, TargetId, QuickPairKeyDerivation.AlgX25519, CallerPub, ResponderPub, KemCt), classical));
        Assert.Throws<ArgumentException>(() => QuickPairKeyDerivation.DerivePairSecretHex(
            new QuickPairTranscriptInput(ReqId, CallerId, TargetId, QuickPairKeyDerivation.AlgX25519MlKem768, CallerPub, ResponderPub, null), classical, pqc));
        Assert.Throws<ArgumentException>(() => QuickPairKeyDerivation.DerivePairSecretHex(
            new QuickPairTranscriptInput(ReqId, CallerId, TargetId, QuickPairKeyDerivation.AlgX25519MlKem768, CallerPub, ResponderPub, "   "), classical, pqc));
        Assert.Throws<ArgumentException>(() => QuickPairKeyDerivation.DerivePairSecretHex(
            new QuickPairTranscriptInput(ReqId, CallerId, TargetId, QuickPairKeyDerivation.AlgX25519MlKem768, CallerPub, ResponderPub, KemCt + "=="), classical, pqc));
        Assert.Throws<ArgumentException>(() => QuickPairKeyDerivation.DerivePairSecretHex(
            new QuickPairTranscriptInput(ReqId, CallerId, TargetId, QuickPairKeyDerivation.AlgX25519, CallerPub, ResponderPub), new byte[32]));
        Assert.Throws<ArgumentException>(() => QuickPairKeyDerivation.DerivePairSecretHex(
            new QuickPairTranscriptInput(ReqId, CallerId, TargetId, QuickPairKeyDerivation.AlgX25519MlKem768, CallerPub, ResponderPub, KemCt), classical));
        Assert.Throws<ArgumentException>(() => QuickPairKeyDerivation.DerivePairSecretHex(
            new QuickPairTranscriptInput(ReqId, CallerId, TargetId, QuickPairKeyDerivation.AlgX25519MlKem768, CallerPub, ResponderPub, KemCt), classical, new byte[32]));
    }
}
