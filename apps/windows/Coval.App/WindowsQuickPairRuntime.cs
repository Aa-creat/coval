using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Coval.Core.Doorbell;
using Coval.Core.Security;

namespace Coval.App;

/// <summary>
/// App-level runtime composing Edge device enrollment (#116), per-device PoP request signing,
/// same-account device directory sync, and cross-network explicit-consent Quick Pair (#173, #133).
/// Zero-reflection and PublishTrimmed safe. Never persists Cloudflare Access JWTs.
/// </summary>
internal sealed class WindowsQuickPairRuntime : IDisposable
{
    private const int PollIntervalSeconds = 25;
    private static volatile WindowsQuickPairRuntime? _activeInstance;

    private DeviceIdentity _identity;
    private readonly TrustStore _trustStore;
    private readonly Action<string, string> _onPeerPaired;
    private readonly Action<string, string> _onPeerRevoked;
    private readonly EdgeAccountDirectoryClient _directoryClient;
    private readonly EdgeDeviceKeyRotationOrchestrator _keyRotationOrchestrator;
    private readonly EdgeQuickPairClient _quickPairClient;
    private readonly EdgeEnrollmentCoordinator _enrollmentCoordinator;
    private readonly X25519QuickPairKeyExchange _keyExchange;
    private readonly SameAccountQuickPairService _quickPairService;
    private readonly QuickPairTrustStoreBridge _trustBridge;
    private readonly QuickPairConsentSession _consentSession;
    private readonly PqcRuntimeSupport _pqcSupport;
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly ConcurrentDictionary<string, byte> _promptedRequestIds = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, CancellationTokenSource> _inFlightQuickPairs = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentBag<DeviceIdentity> _retiredIdentities = [];
    private readonly object _stateLock = new();

    private SameAccountDirectorySnapshot? _lastDirectory;
    private QuickPairUiModel? _lastUiModel;
    private string? _lastError;
    private int _cacheEpoch;
    private int _disposed;

    public event Action? StateChanged;
    public event Action<QuickPairIncomingPrompt>? IncomingConsentRequested;

    public string LocalDeviceId => Volatile.Read(ref _identity).DeviceId;
    public static string? ActiveDeviceId => _activeInstance?.LocalDeviceId;

    public WindowsQuickPairRuntime(
        DeviceIdentity identity,
        TrustStore trustStore,
        Action<string, string> onPeerPaired,
        Action<string, string> onPeerRevoked)
    {
        _identity = identity ?? throw new ArgumentNullException(nameof(identity));
        _trustStore = trustStore ?? throw new ArgumentNullException(nameof(trustStore));
        _onPeerPaired = onPeerPaired ?? throw new ArgumentNullException(nameof(onPeerPaired));
        _onPeerRevoked = onPeerRevoked ?? throw new ArgumentNullException(nameof(onPeerRevoked));

        _pqcSupport = PqcRuntimeProviderRegistry.Default.ProbeSupport();
        _directoryClient = new EdgeAccountDirectoryClient();
        _keyRotationOrchestrator = new EdgeDeviceKeyRotationOrchestrator(_directoryClient);
        _quickPairClient = new EdgeQuickPairClient();
        _enrollmentCoordinator = new EdgeEnrollmentCoordinator(_directoryClient);
        _keyExchange = PqcRuntimeProviderRegistry.Default.CreateQuickPairKeyExchange();
        var orchestrator = new QuickPairOrchestrator(_quickPairClient, _keyExchange);
        _quickPairService = new SameAccountQuickPairService(_enrollmentCoordinator, orchestrator);
        _trustBridge = new QuickPairTrustStoreBridge(_quickPairService, _trustStore, new AppTrustStorePersistence());
        _consentSession = new QuickPairConsentSession(_quickPairService, _trustBridge, _trustStore);
        _activeInstance = this;
    }

    public static EdgeRequestPopSigner? CreateOptionalPopSigner()
    {
        WindowsQuickPairRuntime? active = _activeInstance;
        if (active is null || Volatile.Read(ref active._disposed) != 0) return null;
        EdgeRelaySettings settings = EdgeSettingsStore.Load();
        if (!settings.IsDeviceEnrolled || string.IsNullOrWhiteSpace(settings.BaseUrl)) return null;
        return active.SignPopRequest;
    }

    public static Func<string, string, byte[], EdgeDeviceRequestHeaders>? CreateOptionalSignalBoxPopSigner()
    {
        EdgeRequestPopSigner? signer = CreateOptionalPopSigner();
        return signer is null ? null : (method, path, body) => signer(method, path, body);
    }

    public EdgeDeviceRequestHeaders SignPopRequest(string method, string path, ReadOnlySpan<byte> body)
    {
        using ECDsa key = GetDeviceEcdsaPrivateKey();
        return EdgeDeviceAuthSigner.SignEs256(key, method, path, body, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
    }

    public (QuickPairUiModel? UiModel, SameAccountDirectorySnapshot? Directory, string? LastError) GetSnapshot()
    {
        lock (_stateLock) return (_lastUiModel, _lastDirectory, _lastError);
    }

    public bool IsQuickPairInFlight(string deviceId) => _inFlightQuickPairs.ContainsKey(deviceId);

    public void CancelInFlightQuickPair(string deviceId)
    {
        if (_inFlightQuickPairs.TryGetValue(deviceId, out CancellationTokenSource? cts))
        {
            try { cts.Cancel(); } catch { }
        }
    }

    public void Start() => _ = Task.Run(RunBackgroundSyncLoopAsync, CancellationToken.None);

    private async Task RunBackgroundSyncLoopAsync()
    {
        CancellationToken ct = _lifetimeCts.Token;
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(4), ct).ConfigureAwait(false);
            while (!ct.IsCancellationRequested)
            {
                EdgeRelaySettings cfg = EdgeSettingsStore.Load();
                if (cfg.IsDeviceEnrolled && !string.IsNullOrWhiteSpace(cfg.BaseUrl))
                {
                    try { await RefreshAsync(ct).ConfigureAwait(false); }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                    catch { }
                }
                await Task.Delay(TimeSpan.FromSeconds(PollIntervalSeconds), ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
    }

    public async Task<EdgeEnrollOutcome> EnrollWithBrowserCallbackAsync(
        string baseUrl,
        Action<string> openAuthorizeUrl,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(openAuthorizeUrl);
        string cleanBaseUrl = baseUrl.Trim();
        using var listener = new LoopbackAuthCallbackListener();
        EdgeAccessAuthSession session = EdgeAccessAuthFlow.CreateSession(
            edgeBaseUrl: cleanBaseUrl,
            redirectUri: listener.RedirectUri,
            nowMonoMs: Environment.TickCount64,
            deviceId: _identity.DeviceId);

        openAuthorizeUrl(session.AuthorizeUrl);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(_lifetimeCts.Token, ct);
        linkedCts.CancelAfter(TimeSpan.FromMilliseconds(EdgeAccessAuthFlow.DefaultSessionTtlMs));
        EdgeAccessCallbackResult callback = await listener
            .WaitForCallbackAsync(session, () => Environment.TickCount64, linkedCts.Token)
            .ConfigureAwait(false);
        if (!callback.IsSuccess || string.IsNullOrWhiteSpace(callback.AuthorizationCode) || string.IsNullOrWhiteSpace(callback.CodeVerifier))
        {
            string err = callback.ErrorCode ?? callback.Status.ToString();
            SetLastError(err);
            return new EdgeEnrollOutcome(StatusCode: 400, Ok: false, Error: err);
        }

        using var browserClient = new EdgeBrowserEnrollClient();
        using ECDsa key = GetDeviceEcdsaPrivateKey();
        EdgeEnrollOutcome outcome = await browserClient.CompleteEs256Async(
            baseUrl: cleanBaseUrl,
            authorizationCode: callback.AuthorizationCode,
            codeVerifier: callback.CodeVerifier,
            redirectUri: listener.RedirectUri,
            deviceIdentityKey: key,
            deviceLabel: Environment.MachineName,
            ct: linkedCts.Token).ConfigureAwait(false);
        if (!outcome.Ok)
        {
            SetLastError(outcome.Error ?? $"http_{outcome.StatusCode}");
            return outcome;
        }

        EdgeRelaySettings current = EdgeSettingsStore.Load();
        EdgeSettingsStore.Save(current with { BaseUrl = cleanBaseUrl, IsDeviceEnrolled = true });
        await RefreshAsync(ct).ConfigureAwait(false);
        return outcome;
    }

    public async Task<EdgeEnrollOutcome> EnrollWithAccessJwtAsync(string baseUrl, string transientAccessJwt, CancellationToken ct = default)
    {
        using ECDsa key = GetDeviceEcdsaPrivateKey();
        EdgeEnrollOutcome outcome = await _enrollmentCoordinator.EnrollEs256Async(
            baseUrl: baseUrl,
            transientAccessJwt: transientAccessJwt,
            deviceIdentityKey: key,
            deviceLabel: Environment.MachineName,
            ct: ct).ConfigureAwait(false);

        if (!outcome.Ok)
        {
            SetLastError(outcome.Error ?? $"http_{outcome.StatusCode}");
            return outcome;
        }

        EdgeRelaySettings current = EdgeSettingsStore.Load();
        EdgeSettingsStore.Save(current with { BaseUrl = baseUrl.Trim(), IsDeviceEnrolled = true });
        await RefreshAsync(ct).ConfigureAwait(false);
        return outcome;
    }

    public async Task<QuickPairSessionRefreshResult?> RefreshAsync(CancellationToken ct = default)
    {
        int epoch = Volatile.Read(ref _cacheEpoch);
        EdgeRelaySettings cfg = EdgeSettingsStore.Load();
        if (string.IsNullOrWhiteSpace(cfg.BaseUrl))
        {
            ResetCachedState();
            return null;
        }

        using ECDsa key = GetDeviceEcdsaPrivateKey();
        QuickPairSessionRefreshResult result = await _consentSession.RefreshAsync(
            baseUrl: cfg.BaseUrl,
            localDeviceId: _identity.DeviceId,
            deviceIdentityKey: key,
            ct: ct).ConfigureAwait(false);

        if (Volatile.Read(ref _cacheEpoch) != epoch)
            return null;

        QuickPairUiModel? uiModel = result.ConsentSnapshot is not null
            ? QuickPairUiPresenter.Project(result.ConsentSnapshot)
            : null;
        string? error = !result.Directory.Ok
            ? result.Directory.Error ?? $"http_{result.Directory.StatusCode}"
            : (result.Pending is { Ok: false } ? result.Pending.Error ?? $"http_{result.Pending.StatusCode}" : null);

        if (result.Directory.Ok && !string.IsNullOrWhiteSpace(result.Directory.Subject))
        {
            if (!string.Equals(cfg.AccountEmail, result.Directory.Subject, StringComparison.Ordinal) || !cfg.IsDeviceEnrolled)
            {
                if (Volatile.Read(ref _cacheEpoch) != epoch) return null;
                try { EdgeSettingsStore.Save(cfg with { AccountEmail = result.Directory.Subject, IsDeviceEnrolled = true }); } catch { }
            }
        }
        else if (result.Directory.StatusCode is 401 or 403 && cfg.IsDeviceEnrolled)
        {
            if (Volatile.Read(ref _cacheEpoch) != epoch) return null;
            try { EdgeSettingsStore.Save(cfg with { IsDeviceEnrolled = false }); } catch { }
        }

        List<QuickPairIncomingPrompt> newPrompts = [];
        lock (_stateLock)
        {
            if (Volatile.Read(ref _cacheEpoch) != epoch)
                return null;
            _lastDirectory = result.Directory;
            _lastUiModel = uiModel;
            _lastError = error;
            if (result.ConsentSnapshot is not null)
            {
                foreach (QuickPairIncomingPrompt prompt in result.ConsentSnapshot.IncomingPrompts)
                {
                    if (_promptedRequestIds.TryAdd(prompt.RequestId, 0)) newPrompts.Add(prompt);
                }
            }
        }

        StateChanged?.Invoke();
        foreach (QuickPairIncomingPrompt prompt in newPrompts) IncomingConsentRequested?.Invoke(prompt);
        return result;
    }

    public async Task<QuickPairOrchestrationResult> InitiateQuickPairAsync(QuickPairDeviceCardModel card, CancellationToken ct = default)
    {
        EdgeRelaySettings cfg = EdgeSettingsStore.Load();
        if (string.IsNullOrWhiteSpace(cfg.BaseUrl))
            throw new InvalidOperationException("Edge base URL is not configured.");

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(_lifetimeCts.Token, ct);
        if (!_inFlightQuickPairs.TryAdd(card.DeviceId, linkedCts))
            throw new InvalidOperationException("A quick-pair request to this device is already in progress.");

        StateChanged?.Invoke();
        try
        {
            using ECDsa key = GetDeviceEcdsaPrivateKey();
            IReadOnlyList<string> peerAlgs = [QuickPairKeyDerivation.AlgX25519];
            lock (_stateLock)
            {
                ReconciledAccountDevice? peerRecord = _lastDirectory?.Reconciliation?.Devices
                    .FirstOrDefault(d => string.Equals(d.DeviceId, card.DeviceId, StringComparison.OrdinalIgnoreCase));
                if (peerRecord is not null && !string.IsNullOrWhiteSpace(peerRecord.Alg) &&
                    peerRecord.Alg.StartsWith("ML-DSA", StringComparison.OrdinalIgnoreCase))
                {
                    peerAlgs = [QuickPairKeyDerivation.AlgX25519MlKem768, QuickPairKeyDerivation.AlgX25519];
                }
            }

            QuickPairOrchestrationResult result = await _consentSession.InitiateQuickPairAsync(
                baseUrl: cfg.BaseUrl,
                localDeviceId: _identity.DeviceId,
                deviceIdentityKey: key,
                targetDeviceId: card.DeviceId,
                targetDisplayName: card.DisplayName,
                localSupportsPqc: _pqcSupport.MlKem768Supported,
                peerSupportedAlgs: peerAlgs,
                callerLabel: Environment.MachineName,
                allowRePairPreviouslyRevoked: card.IsLocallyRevoked,
                ct: linkedCts.Token).ConfigureAwait(false);

            if (result.State == QuickPairOrchestrationState.Accepted)
            {
                _onPeerPaired(card.DeviceId, card.DisplayName);
                _ = Task.Run(() => RefreshAsync(_lifetimeCts.Token), CancellationToken.None);
            }
            return result;
        }
        finally
        {
            _inFlightQuickPairs.TryRemove(card.DeviceId, out _);
            StateChanged?.Invoke();
        }
    }

    public async Task<QuickPairOrchestrationResult> ApproveIncomingAsync(QuickPairIncomingPrompt prompt, CancellationToken ct = default)
    {
        EdgeRelaySettings cfg = EdgeSettingsStore.Load();
        if (string.IsNullOrWhiteSpace(cfg.BaseUrl))
            throw new InvalidOperationException("Edge base URL is not configured.");

        using ECDsa key = GetDeviceEcdsaPrivateKey();
        QuickPairOrchestrationResult result = await _consentSession.ApproveIncomingAsync(
            baseUrl: cfg.BaseUrl,
            localDeviceId: _identity.DeviceId,
            deviceIdentityKey: key,
            prompt: prompt,
            allowRePairPreviouslyRevoked: prompt.RequiresRePairConfirmation,
            localSupportsPqc: _pqcSupport.MlKem768Supported,
            ct: ct).ConfigureAwait(false);

        if (result.State == QuickPairOrchestrationState.Accepted)
        {
            _onPeerPaired(prompt.CallerDeviceId, prompt.CallerDisplayName);
            _ = Task.Run(() => RefreshAsync(_lifetimeCts.Token), CancellationToken.None);
        }
        return result;
    }

    public async Task<EdgeQuickPairStatusOutcome> RejectIncomingAsync(string requestId, CancellationToken ct = default)
    {
        EdgeRelaySettings cfg = EdgeSettingsStore.Load();
        if (string.IsNullOrWhiteSpace(cfg.BaseUrl))
            throw new InvalidOperationException("Edge base URL is not configured.");

        using ECDsa key = GetDeviceEcdsaPrivateKey();
        EdgeQuickPairStatusOutcome outcome = await _consentSession.RejectIncomingAsync(cfg.BaseUrl, key, requestId, ct).ConfigureAwait(false);
        _ = Task.Run(() => RefreshAsync(_lifetimeCts.Token), CancellationToken.None);
        return outcome;
    }

    public async Task<EdgeRevokeOutcome> RevokeDeviceFromAccountAsync(
        string targetDeviceId,
        string displayName,
        string? reason = "user_removed_from_account",
        CancellationToken ct = default)
    {
        EdgeRelaySettings cfg = EdgeSettingsStore.Load();
        if (string.IsNullOrWhiteSpace(cfg.BaseUrl))
            throw new InvalidOperationException("Edge base URL is not configured.");

        using ECDsa key = GetDeviceEcdsaPrivateKey();
        EdgeRevokeOutcome outcome = await _consentSession.RevokeDeviceAsync(cfg.BaseUrl, key, targetDeviceId, reason, ct).ConfigureAwait(false);
        bool isSelf = string.Equals(targetDeviceId.Trim(), _identity.DeviceId, StringComparison.OrdinalIgnoreCase);
        if (outcome.Ok)
        {
            if (isSelf)
            {
                EdgeSettingsStore.Save(cfg with { AccountEmail = string.Empty, IsDeviceEnrolled = false });
                ResetCachedState();
            }
            else
            {
                _onPeerRevoked(targetDeviceId, displayName);
                await RefreshAsync(ct).ConfigureAwait(false);
            }
        }
        else if (isSelf && outcome.StatusCode is 401 or 403 or 404)
        {
            EdgeSettingsStore.Save(cfg with { AccountEmail = string.Empty, IsDeviceEnrolled = false });
            ResetCachedState();
        }
        return outcome;
    }

    public async Task<EdgeRotateDeviceOutcome> RotateDeviceKeyAsync(
        string? reason = "user_requested_rotation",
        CancellationToken ct = default)
    {
        EdgeRelaySettings cfg = EdgeSettingsStore.Load();
        if (!cfg.IsDeviceEnrolled || string.IsNullOrWhiteSpace(cfg.BaseUrl))
            throw new InvalidOperationException("请先配置服务地址并完成本机设备绑定后再轮换密钥。");

        DeviceIdentity current = Volatile.Read(ref _identity);
        (EdgeRotateDeviceOutcome outcome, DeviceIdentity? committed) = await WindowsDeviceKeyRotator.RotateAsync(
            _keyRotationOrchestrator, current, cfg.BaseUrl, AppLocalState.GetDataDir(), reason, ct).ConfigureAwait(false);
        if (outcome.Ok && committed is not null)
        {
            DeviceIdentity previous = Interlocked.Exchange(ref _identity, committed);
            if (!ReferenceEquals(previous, committed)) _retiredIdentities.Add(previous);
            ResetCachedState();
            await RefreshAsync(ct).ConfigureAwait(false);
        }
        return outcome;
    }

    private ECDsa GetDeviceEcdsaPrivateKey() =>
        Volatile.Read(ref _identity).Certificate.GetECDsaPrivateKey()
        ?? throw new InvalidOperationException("Local device identity does not expose an ECDSA P-256 private key.");

    private void SetLastError(string error)
    {
        lock (_stateLock) _lastError = error;
        StateChanged?.Invoke();
    }

    public void ReleasePromptedRequest(string requestId)
    {
        if (!string.IsNullOrWhiteSpace(requestId)) _promptedRequestIds.TryRemove(requestId, out _);
    }

    public void ResetCachedState()
    {
        Interlocked.Increment(ref _cacheEpoch);
        foreach (CancellationTokenSource cts in _inFlightQuickPairs.Values)
        {
            try { cts.Cancel(); } catch { }
        }
        lock (_stateLock)
        {
            _lastDirectory = null;
            _lastUiModel = null;
            _lastError = null;
        }
        _promptedRequestIds.Clear();
        StateChanged?.Invoke();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        if (ReferenceEquals(_activeInstance, this)) _activeInstance = null;
        try { _lifetimeCts.Cancel(); } catch { }
        foreach (CancellationTokenSource cts in _inFlightQuickPairs.Values)
        {
            try { cts.Cancel(); } catch { }
        }
        _inFlightQuickPairs.Clear();
        _lifetimeCts.Dispose();
        _keyExchange.Dispose();
        _quickPairClient.Dispose();
        _directoryClient.Dispose();
        while (_retiredIdentities.TryTake(out DeviceIdentity? retired))
        {
            try { retired.Dispose(); } catch { }
        }
    }

    private sealed class AppTrustStorePersistence : ITrustStorePersistence
    {
        public void SaveTrusted(string serializedTrusted) =>
            AppIdentityStorage.SaveSerializedTrusted(AppLocalState.GetDataDir(), serializedTrusted);

        public void SaveRevoked(string serializedRevoked) =>
            AppIdentityStorage.SaveSerializedRevoked(AppLocalState.GetDataDir(), serializedRevoked);
    }
}
