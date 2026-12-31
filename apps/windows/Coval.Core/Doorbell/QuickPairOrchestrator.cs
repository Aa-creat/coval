using System.Security.Cryptography;

namespace Coval.Core.Doorbell;

public sealed record QuickPairInitiatorOffer(string CallerEphemeralPubKeyB64);

public sealed record QuickPairResponderAnswer(
    string ResponderEphemeralPubKeyB64,
    string? KemCiphertextB64,
    string PairSecretHex);

/// <summary>
/// Pluggable ephemeral key-exchange provider for same-account cross-network Quick Pairing (#173, #133).
/// </summary>
public interface IQuickPairKeyExchange
{
    QuickPairInitiatorOffer CreateOffer(string alg);

    string CompleteInitiator(
        string requestId,
        string alg,
        string localDeviceId,
        string peerDeviceId,
        string responderEphemeralPubKeyB64,
        string? kemCiphertextB64);

    QuickPairResponderAnswer Respond(
        string requestId,
        string alg,
        string callerDeviceId,
        string localDeviceId,
        string callerEphemeralPubKeyB64);
}

public enum QuickPairOrchestrationState
{
    Accepted,
    Rejected,
    Cancelled,
    Expired,
    Failed
}

public sealed record QuickPairOrchestrationResult(
    QuickPairOrchestrationState State,
    string? RequestId = null,
    string? PeerDeviceId = null,
    string? Alg = null,
    string? PairSecretHex = null,
    string? Error = null);

/// <summary>
/// Zero-auto-pair, single-step consent orchestrator over <see cref="EdgeQuickPairClient"/>.
/// Never persists trust unless explicit peer consent succeeds end-to-end.
/// </summary>
public sealed class QuickPairOrchestrator
{
    private readonly EdgeQuickPairClient _client;
    private readonly IQuickPairKeyExchange _keyExchange;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;
    private readonly Func<string> _requestIdGenerator;

    public QuickPairOrchestrator(
        EdgeQuickPairClient client,
        IQuickPairKeyExchange keyExchange,
        Func<TimeSpan, CancellationToken, Task>? delay = null,
        Func<string>? requestIdGenerator = null)
    {
        _client = client ?? throw new ArgumentNullException(nameof(client));
        _keyExchange = keyExchange ?? throw new ArgumentNullException(nameof(keyExchange));
        _delay = delay ?? Task.Delay;
        _requestIdGenerator = requestIdGenerator ?? GenerateRequestId;
    }

    public async Task<QuickPairOrchestrationResult> InitiateAndPollAsync(
        string baseUrl,
        string localDeviceId,
        string targetDeviceId,
        string alg = EdgeQuickPairClient.AlgX25519,
        int ttlMs = EdgeQuickPairClient.MaxTtlMs,
        TimeSpan? pollInterval = null,
        int maxPollAttempts = 90,
        string? callerLabel = null,
        EdgeRequestPopSigner? popSigner = null,
        Action<string, string, string>? onTrustEstablished = null,
        CancellationToken ct = default)
    {
        string localId = NormalizeHex64(localDeviceId, nameof(localDeviceId));
        string targetId = NormalizeHex64(targetDeviceId, nameof(targetDeviceId));
        if (string.Equals(localId, targetId, StringComparison.Ordinal))
            throw new ArgumentException("Cannot quick-pair a device with itself.", nameof(targetDeviceId));
        if (maxPollAttempts <= 0)
            throw new ArgumentOutOfRangeException(nameof(maxPollAttempts), "maxPollAttempts must be positive.");

        TimeSpan interval = pollInterval ?? TimeSpan.FromSeconds(2);
        if (interval < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(pollInterval), "pollInterval cannot be negative.");

        string requestId = _requestIdGenerator();
        QuickPairInitiatorOffer offer = _keyExchange.CreateOffer(alg);
        EdgeQuickPairCreateOutcome created = await _client.CreateRequestAsync(
            baseUrl,
            requestId,
            targetId,
            offer.CallerEphemeralPubKeyB64,
            alg,
            ttlMs,
            callerLabel,
            popSigner,
            ct).ConfigureAwait(false);

        if (!created.Ok)
        {
            return new QuickPairOrchestrationResult(
                QuickPairOrchestrationState.Failed,
                RequestId: requestId,
                PeerDeviceId: targetId,
                Alg: alg,
                Error: created.Error ?? $"http_{created.StatusCode}");
        }

        for (int attempt = 0; attempt < maxPollAttempts; attempt++)
        {
            if (ct.IsCancellationRequested)
            {
                await TryCancelBestEffortAsync(baseUrl, requestId, popSigner).ConfigureAwait(false);
                return new QuickPairOrchestrationResult(
                    QuickPairOrchestrationState.Cancelled,
                    RequestId: requestId,
                    PeerDeviceId: targetId,
                    Alg: alg);
            }

            EdgeQuickPairStatusOutcome status;
            try
            {
                status = await _client.GetStatusAsync(baseUrl, requestId, popSigner, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                await TryCancelBestEffortAsync(baseUrl, requestId, popSigner).ConfigureAwait(false);
                return new QuickPairOrchestrationResult(
                    QuickPairOrchestrationState.Cancelled,
                    RequestId: requestId,
                    PeerDeviceId: targetId,
                    Alg: alg);
            }
            catch (OperationCanceledException)
            {
                return new QuickPairOrchestrationResult(
                    QuickPairOrchestrationState.Failed,
                    RequestId: requestId,
                    PeerDeviceId: targetId,
                    Alg: alg,
                    Error: "request_timeout");
            }

            if (status.StatusCode == 404)
            {
                return new QuickPairOrchestrationResult(
                    QuickPairOrchestrationState.Expired,
                    RequestId: requestId,
                    PeerDeviceId: targetId,
                    Alg: alg,
                    Error: status.Error ?? "pair_request_not_found");
            }

            if (!status.Ok)
            {
                return new QuickPairOrchestrationResult(
                    QuickPairOrchestrationState.Failed,
                    RequestId: requestId,
                    PeerDeviceId: targetId,
                    Alg: alg,
                    Error: status.Error ?? $"http_{status.StatusCode}");
            }

            string currentState = status.Status ?? status.Request?.Status ?? string.Empty;
            if (string.Equals(currentState, "accepted", StringComparison.Ordinal))
            {
                string? reportedAlg = status.Request?.Alg;
                if (!string.IsNullOrWhiteSpace(reportedAlg) &&
                    !string.Equals(reportedAlg, alg, StringComparison.Ordinal))
                {
                    return new QuickPairOrchestrationResult(
                        QuickPairOrchestrationState.Failed,
                        RequestId: requestId,
                        PeerDeviceId: targetId,
                        Alg: alg,
                        Error: "alg_mismatch");
                }

                string? responderPub = status.Request?.ResponderEphemeralPubKeyB64;
                if (string.IsNullOrWhiteSpace(responderPub))
                {
                    return new QuickPairOrchestrationResult(
                        QuickPairOrchestrationState.Failed,
                        RequestId: requestId,
                        PeerDeviceId: targetId,
                        Alg: alg,
                        Error: "missing_responder_ephemeral_key");
                }

                string pairSecretHex = _keyExchange.CompleteInitiator(
                    requestId,
                    alg,
                    localId,
                    targetId,
                    responderPub,
                    status.Request?.KemCiphertextB64);

                onTrustEstablished?.Invoke(targetId, pairSecretHex, alg);
                return new QuickPairOrchestrationResult(
                    QuickPairOrchestrationState.Accepted,
                    RequestId: requestId,
                    PeerDeviceId: targetId,
                    Alg: alg,
                    PairSecretHex: pairSecretHex);
            }

            if (string.Equals(currentState, "rejected", StringComparison.Ordinal))
            {
                return new QuickPairOrchestrationResult(
                    QuickPairOrchestrationState.Rejected,
                    RequestId: requestId,
                    PeerDeviceId: targetId,
                    Alg: alg);
            }

            if (string.Equals(currentState, "cancelled", StringComparison.Ordinal))
            {
                return new QuickPairOrchestrationResult(
                    QuickPairOrchestrationState.Cancelled,
                    RequestId: requestId,
                    PeerDeviceId: targetId,
                    Alg: alg);
            }

            if (string.Equals(currentState, "expired", StringComparison.Ordinal))
            {
                return new QuickPairOrchestrationResult(
                    QuickPairOrchestrationState.Expired,
                    RequestId: requestId,
                    PeerDeviceId: targetId,
                    Alg: alg,
                    Error: status.Error ?? "pair_request_expired");
            }

            if (attempt + 1 < maxPollAttempts)
            {
                try
                {
                    await _delay(interval, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    await TryCancelBestEffortAsync(baseUrl, requestId, popSigner).ConfigureAwait(false);
                    return new QuickPairOrchestrationResult(
                        QuickPairOrchestrationState.Cancelled,
                        RequestId: requestId,
                        PeerDeviceId: targetId,
                        Alg: alg);
                }
            }
        }

        await TryCancelBestEffortAsync(baseUrl, requestId, popSigner).ConfigureAwait(false);
        return new QuickPairOrchestrationResult(
            QuickPairOrchestrationState.Expired,
            RequestId: requestId,
            PeerDeviceId: targetId,
            Alg: alg,
            Error: "poll_timeout");
    }

    public Task<EdgeQuickPairPendingOutcome> ListPendingAsync(
        string baseUrl,
        EdgeRequestPopSigner? popSigner = null,
        CancellationToken ct = default)
        => _client.ListPendingAsync(baseUrl, popSigner, ct);

    public async Task<QuickPairOrchestrationResult> AcceptPendingAsync(
        string baseUrl,
        string localDeviceId,
        EdgeQuickPairItem pendingItem,
        EdgeRequestPopSigner? popSigner = null,
        Action<string, string, string>? onTrustEstablished = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(pendingItem);
        string localId = NormalizeHex64(localDeviceId, nameof(localDeviceId));
        string callerId = NormalizeHex64(pendingItem.CallerDeviceId, nameof(pendingItem));
        string targetId = NormalizeHex64(pendingItem.TargetDeviceId, nameof(pendingItem));
        if (!string.Equals(targetId, localId, StringComparison.Ordinal))
            throw new ArgumentException("Pending request targetDeviceId does not match localDeviceId.", nameof(pendingItem));
        if (string.Equals(callerId, localId, StringComparison.Ordinal))
            throw new ArgumentException("Cannot accept a self-pairing request.", nameof(pendingItem));
        if (string.IsNullOrWhiteSpace(pendingItem.CallerEphemeralPubKeyB64))
            throw new ArgumentException("Pending request is missing callerEphemeralPubKeyB64.", nameof(pendingItem));

        QuickPairResponderAnswer answer = _keyExchange.Respond(
            pendingItem.RequestId,
            pendingItem.Alg,
            callerId,
            localId,
            pendingItem.CallerEphemeralPubKeyB64);

        EdgeQuickPairStatusOutcome accepted = await _client.AcceptRequestAsync(
            baseUrl,
            pendingItem.RequestId,
            answer.ResponderEphemeralPubKeyB64,
            pendingItem.Alg,
            answer.KemCiphertextB64,
            popSigner,
            ct).ConfigureAwait(false);

        if (!accepted.Ok)
        {
            return new QuickPairOrchestrationResult(
                QuickPairOrchestrationState.Failed,
                RequestId: pendingItem.RequestId,
                PeerDeviceId: callerId,
                Alg: pendingItem.Alg,
                Error: accepted.Error ?? $"http_{accepted.StatusCode}");
        }

        onTrustEstablished?.Invoke(callerId, answer.PairSecretHex, pendingItem.Alg);
        return new QuickPairOrchestrationResult(
            QuickPairOrchestrationState.Accepted,
            RequestId: pendingItem.RequestId,
            PeerDeviceId: callerId,
            Alg: pendingItem.Alg,
            PairSecretHex: answer.PairSecretHex);
    }

    public Task<EdgeQuickPairStatusOutcome> RejectPendingAsync(
        string baseUrl,
        string requestId,
        EdgeRequestPopSigner? popSigner = null,
        CancellationToken ct = default)
        => _client.RejectOrCancelAsync(baseUrl, requestId, "reject", popSigner, ct);

    private async Task TryCancelBestEffortAsync(
        string baseUrl,
        string requestId,
        EdgeRequestPopSigner? popSigner)
    {
        try
        {
            using var cancelCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await _client.RejectOrCancelAsync(baseUrl, requestId, "cancel", popSigner, cancelCts.Token)
                .ConfigureAwait(false);
        }
        catch
        {
            // Best-effort server cleanup on local cancellation or timeout.
        }
    }

    private static string GenerateRequestId()
        => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));

    private static string NormalizeHex64(string value, string paramName)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new ArgumentException("Device ID is required.", paramName);
        string trimmed = value.Trim().ToLowerInvariant();
        if (trimmed.Length != 64)
            throw new ArgumentException("Device ID must be 64 hex characters.", paramName);
        foreach (char c in trimmed)
        {
            bool isHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!isHex)
                throw new ArgumentException("Device ID must be 64 hex characters.", paramName);
        }
        return trimmed;
    }
}
