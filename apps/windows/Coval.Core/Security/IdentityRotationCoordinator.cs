namespace Coval.Core.Security;

public sealed record IdentityRotationApplyResult(
    bool Applied,
    string? ErrorCode = null,
    string? OldDeviceId = null,
    string? NewDeviceId = null,
    string? NewAlg = null,
    bool PreservedPairSecret = false);

/// <summary>
/// Thread-safe coordinator that signs and applies verified identity key rotations
/// (e.g., ES256 -> ML-DSA-65/87) against <see cref="TrustStore"/> without forcing manual re-pairing
/// (#133 Phase C).
/// </summary>
public sealed class IdentityRotationCoordinator
{
    private readonly TrustStore _trustStore;
    private readonly long _maxSkewMs;
    private readonly int _maxReplayEntries;
    private readonly object _gate = new();
    private readonly LinkedList<string> _replayOrder = new();
    private readonly Dictionary<string, LinkedListNode<string>> _replayIndex = new(StringComparer.Ordinal);

    public IdentityRotationCoordinator(
        TrustStore trustStore,
        long maxSkewMs = IdentityRotationCodec.DefaultMaxSkewMs,
        int maxReplayEntries = 256)
    {
        _trustStore = trustStore ?? throw new ArgumentNullException(nameof(trustStore));
        if (maxSkewMs < 0)
            throw new ArgumentOutOfRangeException(nameof(maxSkewMs), "maxSkewMs must be non-negative.");
        if (maxReplayEntries <= 0)
            throw new ArgumentOutOfRangeException(nameof(maxReplayEntries), "maxReplayEntries must be positive.");
        _maxSkewMs = maxSkewMs;
        _maxReplayEntries = maxReplayEntries;
    }

    /// <summary>
    /// Creates a dual-signed <see cref="IdentityRotationPayload"/> using any algorithm-agnostic
    /// <see cref="IIdentityKeyProvider"/> pair (such as ES256 -> ES256 or ES256 -> ML-DSA-65/87).
    /// </summary>
    public static IdentityRotationPayload CreateSignedRotation(
        IIdentityKeyProvider oldProvider,
        IIdentityKeyProvider newProvider,
        long issuedAtMs,
        string nonceHex)
    {
        ArgumentNullException.ThrowIfNull(oldProvider);
        ArgumentNullException.ThrowIfNull(newProvider);
        if (!IsValidNonceHex(nonceHex))
            throw new ArgumentException("Invalid nonceHex.", nameof(nonceHex));

        string oldId = oldProvider.DeviceId;
        string newId = newProvider.DeviceId;
        if (string.Equals(oldId, newId, StringComparison.Ordinal))
            throw new ArgumentException("New identity key must differ from old identity key.", nameof(newProvider));

        string oldAlg = oldProvider.WireAlgorithm;
        string newAlg = newProvider.WireAlgorithm;
        if (!IdentityRotationCodec.IsSupportedAlg(oldAlg))
            throw new ArgumentException($"Unsupported oldAlg: {oldAlg}", nameof(oldProvider));
        if (!IdentityRotationCodec.IsSupportedAlg(newAlg))
            throw new ArgumentException($"Unsupported newAlg: {newAlg}", nameof(newProvider));

        byte[] newSpki = newProvider.ExportSubjectPublicKeyInfo();
        string newSpkiB64 = EncodeBase64Url(newSpki);
        byte[] canonical = IdentityRotationCodec.BuildCanonicalMessage(
            oldId,
            newId,
            oldAlg,
            newAlg,
            newSpkiB64,
            issuedAtMs,
            nonceHex);
        byte[] oldSig = oldProvider.SignData(canonical);
        byte[] newSig = newProvider.SignData(canonical);

        return new IdentityRotationPayload(
            oldId,
            newId,
            oldAlg,
            newAlg,
            newSpkiB64,
            issuedAtMs,
            nonceHex,
            EncodeBase64Url(oldSig),
            EncodeBase64Url(newSig));
    }

    /// <summary>
    /// Verifies <paramref name="payload"/> against <paramref name="oldSpkiDer"/> and atomically migrates
    /// the trusted peer record from <c>OldDeviceId</c> to <c>NewDeviceId</c>, preserving
    /// <c>DisplayName</c> and <c>PairSecretHex</c>.
    /// </summary>
    public IdentityRotationApplyResult ApplyRotation(
        IdentityRotationPayload payload,
        ReadOnlySpan<byte> oldSpkiDer,
        long nowMs,
        long monoMs,
        IdentitySignatureVerifier? customVerifier = null)
    {
        IdentityRotationVerificationResult verification = IdentityRotationCodec.Verify(
            payload,
            oldSpkiDer,
            nowMs,
            _maxSkewMs,
            customVerifier);
        if (!verification.IsValid)
            return Fail(verification.ErrorCode ?? "verification_failed");

        string? oldId = verification.OldDeviceId;
        string? newId = verification.NewDeviceId;
        string? newAlg = verification.NewAlg;
        if (string.IsNullOrEmpty(oldId) || string.IsNullOrEmpty(newId))
            return Fail("invalid_device_id");
        if (string.IsNullOrEmpty(newAlg))
            return Fail("unsupported_alg");

        string replayKey = $"{oldId}|{payload.NonceHex}";

        lock (_gate)
        {
            if (_replayIndex.ContainsKey(replayKey))
                return Fail("replayed_rotation_nonce");
            if (_trustStore.IsRevoked(oldId))
                return Fail("old_device_revoked");

            TrustedPeerRecord? oldRecord = null;
            foreach (TrustedPeerRecord rec in _trustStore.ListTrusted())
            {
                if (string.Equals(rec.DeviceId, oldId, StringComparison.Ordinal))
                {
                    oldRecord = rec;
                    break;
                }
            }
            if (oldRecord is null)
                return Fail("old_device_not_trusted");

            if (_trustStore.IsRevoked(newId))
                return Fail("new_device_revoked");
            if (_trustStore.IsTrusted(newId))
                return Fail("new_device_already_trusted");

            _trustStore.Trust(newId, oldRecord.DisplayName, monoMs, oldRecord.PairSecretHex);
            _trustStore.Unpair(oldId);
            RecordReplayKeyLocked(replayKey);

            return new IdentityRotationApplyResult(
                Applied: true,
                OldDeviceId: oldId,
                NewDeviceId: newId,
                NewAlg: newAlg,
                PreservedPairSecret: !string.IsNullOrWhiteSpace(oldRecord.PairSecretHex));
        }
    }

    private void RecordReplayKeyLocked(string replayKey)
    {
        if (_replayIndex.TryGetValue(replayKey, out LinkedListNode<string>? existing))
        {
            _replayOrder.Remove(existing);
            _replayOrder.AddLast(existing);
            return;
        }
        if (_replayIndex.Count >= _maxReplayEntries && _replayOrder.First is LinkedListNode<string> oldest)
        {
            _replayOrder.RemoveFirst();
            _replayIndex.Remove(oldest.Value);
        }
        LinkedListNode<string> node = _replayOrder.AddLast(replayKey);
        _replayIndex[replayKey] = node;
    }

    private static string EncodeBase64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static bool IsValidNonceHex(string? value)
    {
        if (value is null || value.Length < 32 || value.Length > 128 || (value.Length & 1) != 0)
            return false;
        foreach (char c in value)
        {
            bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!ok) return false;
        }
        return true;
    }

    private static IdentityRotationApplyResult Fail(string code) => new(Applied: false, ErrorCode: code);
}
