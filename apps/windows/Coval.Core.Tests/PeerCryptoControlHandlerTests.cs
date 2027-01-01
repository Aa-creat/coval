using System.Security.Cryptography;
using System.Text.Json;
using Coval.Core.Protocol;
using Coval.Core.Security;
using Coval.Core.Session;
using Xunit;

namespace Coval.Core.Tests;

public sealed class PeerCryptoControlHandlerTests
{
    private const string SamplePairSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private const string SampleNonce = "abcdef0123456789abcdef0123456789";
    private const long NowUnixMs = 1_700_000_000_000L;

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

    private static ControlEnvelope BuildAck(string type, IdentityRotateAckPayload payload, long monoMs, string? replyTo) =>
        new(
            V: PeerSessionManager.CurrentProtocolVersion,
            Id: "ack-0001",
            ReplyTo: replyTo,
            MonoMs: monoMs,
            Type: type,
            Payload: QrPairUriCodec.ToJsonElement(payload, CovalJsonContext.Default.IdentityRotateAckPayload));

    [Fact]
    public void NegotiateHelloCapabilities_FallsBackToLegacyAndUpgradesToHybridPqc()
    {
        var trustStore = new TrustStore();
        var classicalRegistry = new PqcRuntimeProviderRegistry(
            mlDsaProbe: () => false,
            mlKem768Probe: () => false);
        var classicalHandler = new PeerCryptoControlHandler(trustStore, classicalRegistry);

        Assert.True(classicalHandler.TryNegotiateHelloCapabilities(null, out NegotiatedCryptoSuite? legacySuite, out string? err));
        Assert.Null(err);
        Assert.NotNull(legacySuite);
        Assert.Equal(CryptoCapabilitiesCodec.IdentityEs256, legacySuite.IdentityAlg);
        Assert.Equal(CryptoCapabilitiesCodec.KemX25519, legacySuite.KemSuite);
        Assert.False(legacySuite.IsHybridPqc);

        var pqcRegistry = new PqcRuntimeProviderRegistry(
            mlDsaProbe: () => true,
            mlKem768Probe: () => true);
        var pqcHandler = new PeerCryptoControlHandler(trustStore, pqcRegistry);

        Assert.True(pqcHandler.TryNegotiateHelloCapabilities(
            CryptoCapabilities.HybridPqcDefault,
            out NegotiatedCryptoSuite? hybridSuite,
            out string? hybridErr));
        Assert.Null(hybridErr);
        Assert.NotNull(hybridSuite);
        Assert.Equal(CryptoCapabilitiesCodec.IdentityMlDsa65, hybridSuite.IdentityAlg);
        Assert.Equal(CryptoCapabilitiesCodec.KemX25519MlKem768, hybridSuite.KemSuite);
        Assert.True(hybridSuite.IsHybridPqc);
    }

    [Fact]
    public void HandleIdentityRotateEnvelope_MigratesEs256AndEmitsSignedAckEnvelope()
    {
        using var oldKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        using var newKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        var trustStore = new TrustStore();
        trustStore.Trust(oldKey.DeviceId, "Pixel 10", 100L, SamplePairSecret);

        var handler = new PeerCryptoControlHandler(trustStore);
        IdentityRotationPayload rotation = IdentityRotationCoordinator.CreateSignedRotation(
            oldKey,
            newKey,
            NowUnixMs,
            SampleNonce);

        var envelope = new ControlEnvelope(
            V: 5,
            Id: "rot-1",
            ReplyTo: null,
            MonoMs: 250L,
            Type: PeerCryptoControlHandler.IdentityRotateEnvelopeType,
            Payload: QrPairUriCodec.ToJsonElement(rotation, CovalJsonContext.Default.IdentityRotationPayload));

        IdentityRotateControlOutcome outcome = handler.HandleIdentityRotateEnvelope(
            envelope,
            oldKey.DeviceId,
            oldKey.ExportSubjectPublicKeyInfo(),
            NowUnixMs + 1_000L,
            nowMonoMs: 300L,
            BuildAck);

        Assert.True(outcome.Result.Applied);
        Assert.Equal(PeerCryptoControlHandler.IdentityRotateAckEnvelopeType, outcome.AckEnvelope.Type);
        Assert.Equal("rot-1", outcome.AckEnvelope.ReplyTo);

        IdentityRotateAckPayload ack = QrPairUriCodec.FromJsonElement(
            outcome.AckEnvelope.Payload,
            CovalJsonContext.Default.IdentityRotateAckPayload);
        Assert.True(ack.Accepted);
        Assert.Null(ack.ErrorCode);
        Assert.Equal(oldKey.DeviceId, ack.OldDeviceId);
        Assert.Equal(newKey.DeviceId, ack.NewDeviceId);
        Assert.Equal(IdentityRotationCodec.AlgEs256, ack.NewAlg);
        Assert.True(trustStore.IsTrusted(newKey.DeviceId));
        Assert.False(trustStore.IsTrusted(oldKey.DeviceId));
        Assert.True(trustStore.TryGetPairSecret(newKey.DeviceId, out byte[] migratedSecret));
        Assert.Equal(SamplePairSecret, Convert.ToHexStringLower(migratedSecret));
    }

    [Fact]
    public void HandleIdentityRotateEnvelope_MigratesToMlDsa65UsingRegistryVerifier()
    {
        using var oldKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        byte[] mlDsaSpki = Enumerable.Range(1, 48).Select(i => (byte)i).ToArray();
        using var newPqcKey = new FakeMlDsa65Provider(mlDsaSpki);
        var trustStore = new TrustStore();
        trustStore.Trust(oldKey.DeviceId, "Tab Ultra", 100L, SamplePairSecret);

        var pqcRegistry = new PqcRuntimeProviderRegistry(
            mlDsaProbe: () => true,
            mlKem768Probe: () => false);

        var handler = new PeerCryptoControlHandler(
            trustStore,
            pqcRegistry,
            rotationVerifier: (alg, spki, msg, sig) =>
                alg == IdentityRotationCodec.AlgMlDsa65 &&
                spki.SequenceEqual(mlDsaSpki) &&
                newPqcKey.VerifyData(msg, sig));
        IdentityRotationPayload rotation = IdentityRotationCoordinator.CreateSignedRotation(
            oldKey,
            newPqcKey,
            NowUnixMs,
            SampleNonce);

        var envelope = new ControlEnvelope(
            V: 5,
            Id: "rot-pqc-1",
            ReplyTo: null,
            MonoMs: 250L,
            Type: PeerCryptoControlHandler.IdentityRotateEnvelopeType,
            Payload: QrPairUriCodec.ToJsonElement(rotation, CovalJsonContext.Default.IdentityRotationPayload));

        IdentityRotateControlOutcome outcome = handler.HandleIdentityRotateEnvelope(
            envelope,
            oldKey.DeviceId,
            oldKey.ExportSubjectPublicKeyInfo(),
            NowUnixMs + 1_000L,
            nowMonoMs: 300L,
            BuildAck);

        Assert.True(outcome.Result.Applied);
        Assert.Equal(IdentityRotationCodec.AlgMlDsa65, outcome.Result.NewAlg);
        Assert.True(trustStore.IsTrusted(newPqcKey.DeviceId));
    }

    [Fact]
    public void HandleIdentityRotateEnvelope_RejectsCrossPeerSpoofingReplayAndInvalidPayload()
    {
        using var victimKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        using var attackerKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        using var newKey = EcdsaP256IdentityKeyProvider.CreateEphemeral();
        var trustStore = new TrustStore();
        trustStore.Trust(victimKey.DeviceId, "Victim", 100L, SamplePairSecret);
        trustStore.Trust(attackerKey.DeviceId, "Attacker", 100L, SamplePairSecret);

        var handler = new PeerCryptoControlHandler(trustStore);
        IdentityRotationPayload rotation = IdentityRotationCoordinator.CreateSignedRotation(
            victimKey,
            newKey,
            NowUnixMs,
            SampleNonce);

        var envelope = new ControlEnvelope(
            V: 5,
            Id: "rot-spoof",
            ReplyTo: null,
            MonoMs: 250L,
            Type: PeerCryptoControlHandler.IdentityRotateEnvelopeType,
            Payload: QrPairUriCodec.ToJsonElement(rotation, CovalJsonContext.Default.IdentityRotationPayload));

        // Attacker tries to rotate victim's identity over attacker's mTLS session.
        IdentityRotateControlOutcome spoof = handler.HandleIdentityRotateEnvelope(
            envelope,
            attackerKey.DeviceId,
            victimKey.ExportSubjectPublicKeyInfo(),
            NowUnixMs + 1_000L,
            nowMonoMs: 300L,
            BuildAck);
        Assert.False(spoof.Result.Applied);
        Assert.Equal("peer_identity_mismatch", spoof.Result.ErrorCode);
        Assert.True(trustStore.IsTrusted(victimKey.DeviceId));

        // Malformed payload rejected cleanly.
        using JsonDocument badDoc = JsonDocument.Parse("\"not-an-object\"");
        var badEnvelope = new ControlEnvelope(
            V: 5,
            Id: "rot-bad",
            ReplyTo: null,
            MonoMs: 250L,
            Type: PeerCryptoControlHandler.IdentityRotateEnvelopeType,
            Payload: badDoc.RootElement.Clone());
        IdentityRotateControlOutcome badOutcome = handler.HandleIdentityRotateEnvelope(
            badEnvelope,
            victimKey.DeviceId,
            victimKey.ExportSubjectPublicKeyInfo(),
            NowUnixMs + 1_000L,
            nowMonoMs: 310L,
            BuildAck);
        Assert.False(badOutcome.Result.Applied);
        Assert.Equal("invalid_payload", badOutcome.Result.ErrorCode);

        // Wrong envelope type rejected cleanly.
        var wrongType = envelope with { Type = "ping" };
        IdentityRotateControlOutcome wrongOutcome = handler.HandleIdentityRotateEnvelope(
            wrongType,
            victimKey.DeviceId,
            victimKey.ExportSubjectPublicKeyInfo(),
            NowUnixMs + 1_000L,
            nowMonoMs: 320L,
            BuildAck);
        Assert.False(wrongOutcome.Result.Applied);
        Assert.Equal("unexpected_envelope_type", wrongOutcome.Result.ErrorCode);

        // Valid rotation succeeds once, then replay is rejected.
        IdentityRotateControlOutcome first = handler.HandleIdentityRotateEnvelope(
            envelope,
            victimKey.DeviceId,
            victimKey.ExportSubjectPublicKeyInfo(),
            NowUnixMs + 1_000L,
            nowMonoMs: 330L,
            BuildAck);
        Assert.True(first.Result.Applied);

        IdentityRotateControlOutcome replay = handler.HandleIdentityRotateEnvelope(
            envelope,
            victimKey.DeviceId,
            victimKey.ExportSubjectPublicKeyInfo(),
            NowUnixMs + 2_000L,
            nowMonoMs: 340L,
            BuildAck);
        Assert.False(replay.Result.Applied);
        Assert.Equal("replayed_rotation_nonce", replay.Result.ErrorCode);
    }

    [Fact]
    public void HelloPayload_RoundTripsWithOptionalCryptoCapabilities()
    {
        using var id = DeviceIdentity.Generate("test-win");
        var manifest = new CapabilityManifest(
            id.DeviceId,
            "WinPC",
            "windows",
            5,
            1,
            100,
            PeerSessionManager.DefaultTier1Features);

        var hello = new HelloPayload(
            5,
            5,
            id.DeviceId,
            "boot-1",
            1,
            100,
            manifest,
            CryptoCapabilities.HybridPqcDefault);

        JsonElement el = QrPairUriCodec.ToJsonElement(hello, CovalJsonContext.Default.HelloPayload);
        HelloPayload decoded = QrPairUriCodec.FromJsonElement(el, CovalJsonContext.Default.HelloPayload);

        Assert.NotNull(decoded.CryptoCapabilities);
        Assert.Equal(CryptoCapabilities.HybridPqcDefault.IdentityAlgs, decoded.CryptoCapabilities.IdentityAlgs);
        Assert.Equal(CryptoCapabilities.HybridPqcDefault.KemSuites, decoded.CryptoCapabilities.KemSuites);
    }
}
