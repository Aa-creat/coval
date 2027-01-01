namespace Coval.Core.Security;

public sealed record IdentityRotationApplyResult(
    bool Applied,
    string? ErrorCode = null,
    string? OldDeviceId = null,
    string? NewDeviceId = null,
    string? NewAlg = null,
    bool PreservedPairSecret = false,
    byte[]? NewSpkiDer = null);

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
    private readonly LinkedList<(string Key, long ExpiresAtMs)> _replayOrder = new();
    private readonly Dictionary<string, LinkedListNode<(string Key, long ExpiresAtMs)>> _replayIndex = new(StringComparer.Ordinal);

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
        IdentitySignatureVerifier? customVerifier = null,
        Action? persistTrustStore = null)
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
        long expiresAtMs = payload.IssuedAtMs > long.MaxValue - _maxSkewMs
            ? long.MaxValue
            : payload.IssuedAtMs + _maxSkewMs;

        lock (_gate)
        {
            if (_replayIndex.ContainsKey(replayKey))
                return Fail("replayed_rotation_nonce");

            TrustRotationResult rotation = _trustStore.RotateTrusted(oldId, newId, monoMs);
            if (!rotation.Rotated)
                return Fail(rotation.ErrorCode ?? "rotation_failed");

            if (persistTrustStore is not null)
            {
                try
                {
                    persistTrustStore();
                }
                catch
                {
                    _trustStore.RotateTrusted(newId, oldId, monoMs);
                    return Fail("trust_store_persist_failed");
                }
            }

            RecordReplayKeyLocked(replayKey, expiresAtMs, nowMs);
            IdentityRotationCodec.TryDecodeBase64UrlStrict(payload.NewSpkiBase64Url, out byte[] newSpkiDer);

            return new IdentityRotationApplyResult(
                Applied: true,
                OldDeviceId: oldId,
                NewDeviceId: newId,
                NewAlg: newAlg,
                PreservedPairSecret: !string.IsNullOrWhiteSpace(rotation.MigratedRecord?.PairSecretHex),
                NewSpkiDer: newSpkiDer);
        }
    }

    private void RecordReplayKeyLocked(string replayKey, long expiresAtMs, long nowMs)
    {
        LinkedListNode<(string Key, long ExpiresAtMs)>? current = _replayOrder.First;
        while (current is not null)
        {
            LinkedListNode<(string Key, long ExpiresAtMs)>? next = current.Next;
            if (current.Value.ExpiresAtMs < nowMs)
            {
                _replayOrder.Remove(current);
                _replayIndex.Remove(current.Value.Key);
            }
            current = next;
        }
        if (_replayIndex.Count >= _maxReplayEntries && _replayOrder.First is LinkedListNode<(string Key, long ExpiresAtMs)> oldest)
        {
            _replayOrder.RemoveFirst();
            _replayIndex.Remove(oldest.Value.Key);
        }
        LinkedListNode<(string Key, long ExpiresAtMs)> node = _replayOrder.AddLast((replayKey, expiresAtMs));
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
