using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class BleDoorbellWireCodecTests
{
    private const string LocalId = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    [Fact]
    public void SignedWakeFrame_RoundTrip_VerifiesLayoutAndTimestamp()
    {
        byte[] key = SHA256.HashData("test-pair-key"u8);
        long now = 1_767_000_000L;

        byte[] frame = BleDoorbellWireCodec.BuildSignedWakeFrame(BleDoorbellWireCodec.WakeMagic, LocalId, key, now);
        Assert.Equal(BleDoorbellWireCodec.MinFrameLength, frame.Length);
        Assert.Equal(BleDoorbellWireCodec.WakeMagic, frame[..4]);
        Assert.Equal(now, BinaryPrimitives.ReadInt64BigEndian(frame.AsSpan(12, 8)));

        Assert.True(BleDoorbellWireCodec.VerifySignedWakeFrame(frame, key, now + 30, out string prefix, out long ts));
        Assert.Equal("0123456789abcdef", prefix);
        Assert.Equal(now, ts);
    }

    [Fact]
    public void SignedP2pRequestFrame_RejectsExpiredOrTamperedFrames()
    {
        byte[] key = SHA256.HashData("test-pair-key-2"u8);
        long now = 1_767_000_500L;

        byte[] frame = BleDoorbellWireCodec.BuildSignedWakeFrame(BleDoorbellWireCodec.P2pReqMagic, LocalId, key, now);
        Assert.Equal(BleDoorbellWireCodec.P2pReqMagic, frame[..4]);

        // Outside +-60s freshness window
        Assert.False(BleDoorbellWireCodec.VerifySignedWakeFrame(frame, key, now + 61, out _, out _));
        Assert.False(BleDoorbellWireCodec.VerifySignedWakeFrame(frame, key, now - 61, out _, out _));

        // Tampered payload
        byte[] tampered = (byte[])frame.Clone();
        tampered[19] ^= 0x01;
        Assert.False(BleDoorbellWireCodec.VerifySignedWakeFrame(tampered, key, now, out _, out _));

        // Legacy 28-byte truncated frame rejected
        Assert.False(BleDoorbellWireCodec.VerifySignedWakeFrame(frame[..28], key, now, out _, out _));
    }

    [Fact]
    public void TryDecryptP2pCredentials_RoundTripAndTamperRejection()
    {
        byte[] key = SHA256.HashData("test-p2p-cred-key"u8);
        byte[] plain = Encoding.UTF8.GetBytes("DIRECT-Coval|pass1234|192.168.49.1|48912");
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] ct = new byte[plain.Length];
        byte[] tag = new byte[16];
        using (var aes = new AesGcm(key, 16))
        {
            aes.Encrypt(nonce, plain, ct, tag, Encoding.UTF8.GetBytes("coval-ble-p2p-v5"));
        }
        byte[] wire = [.. nonce, .. ct, .. tag];

        Assert.True(BleDoorbellWireCodec.TryDecryptP2pCredentials(key, wire, out byte[] decoded));
        Assert.Equal(plain, decoded);

        wire[^1] ^= 0xFF;
        Assert.False(BleDoorbellWireCodec.TryDecryptP2pCredentials(key, wire, out _));
    }
}
