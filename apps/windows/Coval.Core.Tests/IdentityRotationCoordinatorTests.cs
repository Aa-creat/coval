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
        Assert.Equal("timestamp_out_of_window", expired.ErrorCode);
        Assert.True(trustStore.IsTrusted(oldKey.DeviceId));
        Assert.False(trustStore.IsTrusted(newKey.DeviceId));
    }
}
