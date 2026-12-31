using System.Security.Cryptography;
using System.Text;
using Coval.Core.Security;
using Xunit;

namespace Coval.Core.Tests;

public sealed class IdentityRotationCoordinatorTests
{
    private const string SamplePairSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private const string SampleNonce = "abcdef0123456789abcdef0123456789";
    private const long NowMs = 1_700_000_000_000L;

    private sealed class FakeMlDsa65Provider : IIdentityKeyProvider
    {
        private readonly byte[] _spkiDer;

        public FakeMlDsa65Provider(byte[] spkiDer)
        {
            _spkiDer = (byte[])spkiDer.Clone();
            DeviceId = IdentityKeyAlgorithms.ComputeDeviceId(_spkiDer);
        }

        public IdentityKeyAlgorithm Algorithm => IdentityKeyAlgorithm.MlDsa65;
        public string WireAlgorithm => IdentityKeyAlgorithms.WireMlDsa65;
        public string DeviceId { get; }

        public byte[] ExportSubjectPublicKeyInfo() => (byte[])_spkiDer.Clone();

        public byte[] SignData(ReadOnlySpan<byte> data)
        {
            byte[] combined = new byte[_spkiDer.Length + data.Length];
            Buffer.BlockCopy(_spkiDer, 0, combined, 0, _spkiDer.Length);
            data.CopyTo(combined.AsSpan(_spkiDer.Length));
            return SHA256.HashData(combined);
        }

        public bool VerifyData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature) =>
            SignData(data).AsSpan().SequenceEqual(signature);

        public void Dispose() { }
    }

    [Fact]
    public void ApplyRotation_MigratesEs256PeerAndPreservesDisplayNameAndPairSecret()
    {
        using var oldKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        using var newKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        var trustStore = new TrustStore();
        trustStore.Trust(oldKey.DeviceId, "Pixel 10 Pro", 100L, SamplePairSecret);

        var coordinator = new IdentityRotationCoordinator(trustStore);
        IdentityRotationPayload payload = IdentityRotationCoordinator.CreateSignedRotation(
            oldKey,
            newKey,
            NowMs,
            SampleNonce);

        IdentityRotationApplyResult result = coordinator.ApplyRotation(
            payload,
            oldKey.ExportSubjectPublicKeyInfo(),
            NowMs + 5_000L,
            monoMs: 200L);

        Assert.True(result.Applied);
        Assert.Null(result.ErrorCode);
        Assert.Equal(oldKey.DeviceId, result.OldDeviceId);
        Assert.Equal(newKey.DeviceId, result.NewDeviceId);
        Assert.Equal(IdentityRotationCodec.AlgEs256, result.NewAlg);
        Assert.True(result.PreservedPairSecret);

        Assert.False(trustStore.IsTrusted(oldKey.DeviceId));
        Assert.False(trustStore.IsRevoked(oldKey.DeviceId));
        Assert.True(trustStore.IsTrusted(newKey.DeviceId));
        Assert.True(trustStore.TryGetPairSecret(newKey.DeviceId, out byte[] secret32));
        Assert.Equal(SamplePairSecret, Convert.ToHexStringLower(secret32));
        TrustedPeerRecord migrated = Assert.Single(trustStore.ListTrusted());
        Assert.Equal("Pixel 10 Pro", migrated.DisplayName);
        Assert.Equal(200L, migrated.PairedAtMonoMs);
    }

    [Fact]
    public void ApplyRotation_SupportsEs256ToMlDsa65WithCustomVerifier()
    {
        using var oldKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        using var newPqcKey = new FakeMlDsa65Provider(Encoding.UTF8.GetBytes("fake-ml-dsa-65-spki-der-v1"));
        var trustStore = new TrustStore();
        trustStore.Trust(oldKey.DeviceId, "ThinkPad X1", 100L, SamplePairSecret);

        var coordinator = new IdentityRotationCoordinator(trustStore);
        IdentityRotationPayload payload = IdentityRotationCoordinator.CreateSignedRotation(
            oldKey,
            newPqcKey,
            NowMs,
            SampleNonce);

        bool Verifier(string alg, byte[] spkiDer, byte[] message, byte[] signature)
        {
            if (alg != IdentityRotationCodec.AlgMlDsa65) return false;
            byte[] combined = new byte[spkiDer.Length + message.Length];
            Buffer.BlockCopy(spkiDer, 0, combined, 0, spkiDer.Length);
            Buffer.BlockCopy(message, 0, combined, spkiDer.Length, message.Length);
            return SHA256.HashData(combined).AsSpan().SequenceEqual(signature);
        }

        IdentityRotationApplyResult result = coordinator.ApplyRotation(
            payload,
            oldKey.ExportSubjectPublicKeyInfo(),
            NowMs + 1_000L,
            monoMs: 300L,
            customVerifier: Verifier);

        Assert.True(result.Applied);
        Assert.Equal(IdentityRotationCodec.AlgMlDsa65, result.NewAlg);
        Assert.True(trustStore.IsTrusted(newPqcKey.DeviceId));
        Assert.True(trustStore.TryGetPairSecret(newPqcKey.DeviceId, out byte[] secret32));
        Assert.Equal(SamplePairSecret, Convert.ToHexStringLower(secret32));
    }

    [Fact]
    public void ApplyRotation_RejectsReplayedNonce()
    {
        using var oldKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        using var newKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        var trustStore = new TrustStore();
        trustStore.Trust(oldKey.DeviceId, "Device A", 100L, SamplePairSecret);

        var coordinator = new IdentityRotationCoordinator(trustStore);
        IdentityRotationPayload payload = IdentityRotationCoordinator.CreateSignedRotation(oldKey, newKey, NowMs, SampleNonce);

        Assert.True(coordinator.ApplyRotation(payload, oldKey.ExportSubjectPublicKeyInfo(), NowMs, 200L).Applied);

        trustStore.Unpair(newKey.DeviceId);
        trustStore.Trust(oldKey.DeviceId, "Device A", 250L, SamplePairSecret);
        IdentityRotationApplyResult replay = coordinator.ApplyRotation(payload, oldKey.ExportSubjectPublicKeyInfo(), NowMs + 1_000L, 300L);
        Assert.False(replay.Applied);
        Assert.Equal("replayed_rotation_nonce", replay.ErrorCode);
    }

    [Fact]
    public void ApplyRotation_FailsClosedOnUntrustedRevokedOrCollidingPeers()
    {
        using var oldKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        using var newKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        var trustStore = new TrustStore();
        var coordinator = new IdentityRotationCoordinator(trustStore);
        IdentityRotationPayload payload = IdentityRotationCoordinator.CreateSignedRotation(oldKey, newKey, NowMs, SampleNonce);

        IdentityRotationApplyResult untrusted = coordinator.ApplyRotation(payload, oldKey.ExportSubjectPublicKeyInfo(), NowMs, 100L);
        Assert.False(untrusted.Applied);
        Assert.Equal("old_device_not_trusted", untrusted.ErrorCode);

        trustStore.Revoke(oldKey.DeviceId);
        IdentityRotationApplyResult oldRevoked = coordinator.ApplyRotation(payload, oldKey.ExportSubjectPublicKeyInfo(), NowMs, 100L);
        Assert.False(oldRevoked.Applied);
        Assert.Equal("old_device_revoked", oldRevoked.ErrorCode);

        trustStore.ClearRevoked(oldKey.DeviceId);
        trustStore.Trust(oldKey.DeviceId, "Device A", 100L, SamplePairSecret);
        trustStore.Revoke(newKey.DeviceId);
        IdentityRotationApplyResult newRevoked = coordinator.ApplyRotation(payload, oldKey.ExportSubjectPublicKeyInfo(), NowMs, 200L);
        Assert.False(newRevoked.Applied);
        Assert.Equal("new_device_revoked", newRevoked.ErrorCode);
        Assert.True(trustStore.IsTrusted(oldKey.DeviceId));

        trustStore.ClearRevoked(newKey.DeviceId);
        trustStore.Trust(newKey.DeviceId, "Other Device", 150L, null);
        IdentityRotationApplyResult collision = coordinator.ApplyRotation(payload, oldKey.ExportSubjectPublicKeyInfo(), NowMs, 200L);
        Assert.False(collision.Applied);
        Assert.Equal("new_device_already_trusted", collision.ErrorCode);
        Assert.True(trustStore.IsTrusted(oldKey.DeviceId));
    }

    [Fact]
    public void ApplyRotation_RejectsExpiredTimestamp()
    {
        using var oldKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        using var newKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        var trustStore = new TrustStore();
        trustStore.Trust(oldKey.DeviceId, "Device A", 100L, SamplePairSecret);

        var coordinator = new IdentityRotationCoordinator(trustStore, maxSkewMs: 60_000L);
        IdentityRotationPayload payload = IdentityRotationCoordinator.CreateSignedRotation(oldKey, newKey, NowMs, SampleNonce);

        IdentityRotationApplyResult expired = coordinator.ApplyRotation(
            payload,
            oldKey.ExportSubjectPublicKeyInfo(),
            NowMs + 120_000L,
            monoMs: 200L);
        Assert.False(expired.Applied);
        Assert.Equal("clock_skew_exceeded", expired.ErrorCode);
        Assert.True(trustStore.IsTrusted(oldKey.DeviceId));
        Assert.False(trustStore.IsTrusted(newKey.DeviceId));
    }

    [Fact]
    public void ApplyRotation_PrunesExpiredReplayEntriesBeforeCapacityEviction()
    {
        using var k1 = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        using var k2 = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        using var k3 = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        using var k4 = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        using var k5 = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        var trustStore = new TrustStore();
        trustStore.Trust(k1.DeviceId, "Device A", 100L, SamplePairSecret);

        var coordinator = new IdentityRotationCoordinator(trustStore, maxSkewMs: 10_000L, maxReplayEntries: 2);
        IdentityRotationPayload p1 = IdentityRotationCoordinator.CreateSignedRotation(k1, k2, NowMs, "11111111111111111111111111111111");
        IdentityRotationPayload p2 = IdentityRotationCoordinator.CreateSignedRotation(k2, k3, NowMs + 8_000L, "22222222222222222222222222222222");
        IdentityRotationPayload p3 = IdentityRotationCoordinator.CreateSignedRotation(k3, k4, NowMs + 15_000L, "33333333333333333333333333333333");
        IdentityRotationPayload p4 = IdentityRotationCoordinator.CreateSignedRotation(k4, k5, NowMs + 16_000L, "44444444444444444444444444444444");

        Assert.True(coordinator.ApplyRotation(p1, k1.ExportSubjectPublicKeyInfo(), NowMs, 200L).Applied);
        Assert.True(coordinator.ApplyRotation(p2, k2.ExportSubjectPublicKeyInfo(), NowMs + 8_000L, 300L).Applied);

        // At NowMs + 15_000, p1 (expires at NowMs + 10_000) is expired and pruned before evicting active p2.
        Assert.True(coordinator.ApplyRotation(p3, k3.ExportSubjectPublicKeyInfo(), NowMs + 15_000L, 400L).Applied);

        trustStore.Trust(k2.DeviceId, "Device A", 450L, SamplePairSecret);
        IdentityRotationApplyResult replayP2 = coordinator.ApplyRotation(p2, k2.ExportSubjectPublicKeyInfo(), NowMs + 16_000L, 460L);
        Assert.False(replayP2.Applied);
        Assert.Equal("replayed_rotation_nonce", replayP2.ErrorCode);
        trustStore.Unpair(k2.DeviceId);

        // Applying p4 at NowMs + 16_000 while both p2 and p3 are active evicts oldest active (p2).
        Assert.True(coordinator.ApplyRotation(p4, k4.ExportSubjectPublicKeyInfo(), NowMs + 16_000L, 500L).Applied);

        trustStore.Trust(k3.DeviceId, "Device A", 550L, SamplePairSecret);
        IdentityRotationApplyResult replayP3 = coordinator.ApplyRotation(p3, k3.ExportSubjectPublicKeyInfo(), NowMs + 16_000L, 560L);
        Assert.False(replayP3.Applied);
        Assert.Equal("replayed_rotation_nonce", replayP3.ErrorCode);
    }

    [Fact]
    public void ApplyRotation_FailedVerificationDoesNotPolluteReplayCacheOrTrustStore()
    {
        using var oldKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        using var newKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        var trustStore = new TrustStore();
        trustStore.Trust(oldKey.DeviceId, "Device A", 100L, SamplePairSecret);

        var coordinator = new IdentityRotationCoordinator(trustStore);
        IdentityRotationPayload valid = IdentityRotationCoordinator.CreateSignedRotation(oldKey, newKey, NowMs, SampleNonce);
        IdentityRotationPayload tampered = valid with { EndorsementSigBase64Url = "AAAA" };

        IdentityRotationApplyResult rejected = coordinator.ApplyRotation(tampered, oldKey.ExportSubjectPublicKeyInfo(), NowMs, 200L);
        Assert.False(rejected.Applied);
        Assert.True(trustStore.IsTrusted(oldKey.DeviceId));
        Assert.False(trustStore.IsTrusted(newKey.DeviceId));

        IdentityRotationApplyResult accepted = coordinator.ApplyRotation(valid, oldKey.ExportSubjectPublicKeyInfo(), NowMs + 1_000L, 300L);
        Assert.True(accepted.Applied);
        Assert.True(trustStore.IsTrusted(newKey.DeviceId));
        Assert.False(trustStore.IsTrusted(oldKey.DeviceId));
    }
}
