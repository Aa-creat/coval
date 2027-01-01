using System.Text;
using Coval.Core.Doorbell;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class EdgeRelayFrameCodecTests
{
    [Fact]
    public void TryDerivePairKey32_IsSymmetricAcrossPeerOrderAndReturnsNullWithoutSecret()
    {
        string aliceId = new('a', 64);
        string bobId = new('b', 64);
        string secretHex = new('5', 64);

        var emptyStore = new TrustStore();
        Assert.Null(EdgeRelayFrameCodec.TryDerivePairKey32(aliceId, bobId, emptyStore));
        Assert.Null(EdgeRelayFrameCodec.TryDerivePairKey32(aliceId, bobId, null));

        var storeA = new TrustStore();
        storeA.Trust(bobId, "Bob", 1, secretHex);
        var storeB = new TrustStore();
        storeB.Trust(aliceId, "Alice", 1, secretHex);

        byte[]? keyAB = EdgeRelayFrameCodec.TryDerivePairKey32(aliceId, bobId, storeA);
        byte[]? keyBA = EdgeRelayFrameCodec.TryDerivePairKey32(bobId, aliceId, storeB);

        Assert.NotNull(keyAB);
        Assert.NotNull(keyBA);
        Assert.Equal(32, keyAB!.Length);
        Assert.Equal(keyAB, keyBA);

        string roomAB = EdgeRelayFrameCodec.DeriveRoomId(keyAB);
        string roomBA = EdgeRelayFrameCodec.DeriveRoomId(keyBA!);
        Assert.Equal(64, roomAB.Length);
        Assert.Equal(roomAB, roomBA);
    }

    [Fact]
    public void EncryptAndTryDecryptFrame_RoundTripsAndRejectsTamperingOrWrongRoomAad()
    {
        byte[] key = new byte[32];
        for (int i = 0; i < key.Length; i++) key[i] = (byte)(i + 1);
        string roomId = EdgeRelayFrameCodec.DeriveRoomId(key);
        string payload = "{\"type\":\"ping\",\"id\":\"relay-00000001\"}";

        byte[] frame = EdgeRelayFrameCodec.EncryptFrame(key, roomId, Encoding.UTF8.GetBytes(payload));
        Assert.Equal(EdgeRelayFrameCodec.HeaderBytes + Encoding.UTF8.GetByteCount(payload), frame.Length);

        string? decrypted = EdgeRelayFrameCodec.TryDecryptFrame(key, roomId, frame);
        Assert.Equal(payload, decrypted);

        // Wrong roomId AAD fails closed.
        Assert.Null(EdgeRelayFrameCodec.TryDecryptFrame(key, new string('0', 64), frame));

        // Tampered ciphertext fails closed.
        byte[] tampered = frame.ToArray();
        tampered[^1] ^= 0xFF;
        Assert.Null(EdgeRelayFrameCodec.TryDecryptFrame(key, roomId, tampered));

        // Truncated frame fails closed.
        Assert.Null(EdgeRelayFrameCodec.TryDecryptFrame(key, roomId, frame.AsSpan(0, EdgeRelayFrameCodec.HeaderBytes - 1)));
    }
}
