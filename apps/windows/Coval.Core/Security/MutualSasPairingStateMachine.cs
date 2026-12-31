using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Coval.Core.Security;

public enum MutualSasState
{
    Idle = 0,
    AwaitingMutualConfirm = 1,
    Paired = 2,
    Revoked = 3,
}

public sealed record SasRevocationNotice(
    string LocalDeviceId,
    string RemoteDeviceId,
    string Reason,
    bool InitiatedByLocal,
    long RevokedAtMs);

public sealed class MutualSasPairingStateMachine
{
    public const string SasDomainPrefix = "coval-sas-v5";
    public const long DefaultPairingTimeoutMs = 120_000L;
    public const int MinPairSecretBytes = 32;
    public const int MaxFailedAttempts = 5;

    private string? _expectedSasCode;
    private string? _localDeviceId;
    private string? _remoteDeviceId;
    private long _startedAtMs;
    private long _expiresAtMs;
    private int _failedAttempts;
    private bool _localConfirmed;
    private bool _remoteConfirmed;

    public MutualSasState State { get; private set; } = MutualSasState.Idle;
    public bool LocalConfirmed => _localConfirmed;
    public bool RemoteConfirmed => _remoteConfirmed;
    public SasRevocationNotice? LastRevocation { get; private set; }

    public static string DeriveSixDigitSas(
        ReadOnlySpan<byte> pairSecret,
        string deviceIdA,
        string deviceIdB,
        string sessionNonce)
    {
        if (pairSecret.Length < MinPairSecretBytes)
        {
            throw new ArgumentException($"pairSecret must be at least {MinPairSecretBytes} bytes.", nameof(pairSecret));
        }

        bool allZero = true;
        for (int i = 0; i < pairSecret.Length; i++)
        {
            if (pairSecret[i] != 0)
            {
                allZero = false;
                break;
            }
        }
        if (allZero)
        {
            throw new ArgumentException("pairSecret must not be all zeros.", nameof(pairSecret));
        }

        if (string.IsNullOrWhiteSpace(deviceIdA) || string.IsNullOrWhiteSpace(deviceIdB))
        {
            throw new ArgumentException("Device IDs must be non-empty.");
        }

        if (string.IsNullOrWhiteSpace(sessionNonce))
        {
            throw new ArgumentException("sessionNonce must be non-empty.", nameof(sessionNonce));
        }

        var id1 = deviceIdA.Trim();
        var id2 = deviceIdB.Trim();
        var nonce = sessionNonce.Trim();

        if (string.Equals(id1, id2, StringComparison.Ordinal))
        {
            throw new ArgumentException("Device IDs must be distinct.");
        }

        if (id1.Contains('|') || id2.Contains('|') || nonce.Contains('|'))
        {
            throw new ArgumentException("Device IDs and sessionNonce must not contain '|'.");
        }

        var (first, second) = string.CompareOrdinal(id1, id2) <= 0 ? (id1, id2) : (id2, id1);
        var transcript = $"{SasDomainPrefix}|{first}|{second}|{nonce}";
        var transcriptBytes = Encoding.UTF8.GetBytes(transcript);

        Span<byte> mac = stackalloc byte[32];
        try
        {
            HMACSHA256.HashData(pairSecret, transcriptBytes, mac);

            uint value =
                ((uint)(mac[0] & 0x7F) << 24) |
                ((uint)mac[1] << 16) |
                ((uint)mac[2] << 8) |
                mac[3];
            var code = value % 1_000_000u;
            return code.ToString("D6", CultureInfo.InvariantCulture);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mac);
        }
    }

    public static bool ConstantTimeEqualsSas(string? a, string? b)
    {
        if (string.IsNullOrEmpty(a) || string.IsNullOrEmpty(b) || a.Length != 6 || b.Length != 6)
        {
            return false;
        }

        Span<byte> ba = stackalloc byte[6];
        Span<byte> bb = stackalloc byte[6];
        for (int i = 0; i < 6; i++)
        {
            char ca = a[i];
            char cb = b[i];
            if (ca < '0' || ca > '9' || cb < '0' || cb > '9')
            {
                return false;
            }
            ba[i] = (byte)ca;
            bb[i] = (byte)cb;
        }

        return CryptographicOperations.FixedTimeEquals(ba, bb);
    }

    public string BeginPairing(
        ReadOnlySpan<byte> pairSecret,
        string localDeviceId,
        string remoteDeviceId,
        string sessionNonce,
        long nowMs,
        long timeoutMs = DefaultPairingTimeoutMs)
    {
        if (State != MutualSasState.Idle)
        {
            throw new InvalidOperationException($"Cannot start pairing from state {State}.");
        }

        if (nowMs <= 0 || timeoutMs <= 0 || timeoutMs > long.MaxValue - nowMs)
        {
            throw new ArgumentOutOfRangeException(nameof(timeoutMs), "nowMs and timeoutMs must be positive without overflow.");
        }

        var sas = DeriveSixDigitSas(pairSecret, localDeviceId, remoteDeviceId, sessionNonce);
        _expectedSasCode = sas;
        _localDeviceId = localDeviceId.Trim();
        _remoteDeviceId = remoteDeviceId.Trim();
        _startedAtMs = nowMs;
        _expiresAtMs = nowMs + timeoutMs;
        _failedAttempts = 0;
        _localConfirmed = false;
        _remoteConfirmed = false;
        State = MutualSasState.AwaitingMutualConfirm;
        return sas;
    }

    public bool TryConfirmLocal(string userEnteredSas, long nowMs, out string? error)
    {
        return TryConfirmSide(isLocal: true, userEnteredSas, nowMs, out error);
    }

    public bool TryConfirmRemote(string peerReportedSas, long nowMs, out string? error)
    {
        return TryConfirmSide(isLocal: false, peerReportedSas, nowMs, out error);
    }

    public SasRevocationNotice Revoke(string reason, bool initiatedByLocal, long nowMs)
    {
        if (nowMs <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(nowMs), "nowMs must be positive.");
        }

        if (State == MutualSasState.Revoked && LastRevocation is not null)
        {
            return LastRevocation;
        }

        var cleanReason = string.IsNullOrWhiteSpace(reason) ? "unpaired" : reason.Trim();
        var notice = new SasRevocationNotice(
            _localDeviceId ?? string.Empty,
            _remoteDeviceId ?? string.Empty,
            cleanReason,
            initiatedByLocal,
            nowMs);

        _expectedSasCode = null;
        _localConfirmed = false;
        _remoteConfirmed = false;
        _failedAttempts = 0;
        _startedAtMs = 0;
        _expiresAtMs = 0;
        State = MutualSasState.Revoked;
        LastRevocation = notice;
        return notice;
    }

    private bool TryConfirmSide(bool isLocal, string providedSas, long nowMs, out string? error)
    {
        error = null;

        if (State == MutualSasState.Revoked)
        {
            error = "pairing_revoked";
            return false;
        }

        if (State == MutualSasState.Paired)
        {
            error = "already_paired";
            return false;
        }

        if (State != MutualSasState.AwaitingMutualConfirm || _expectedSasCode is null)
        {
            error = "pairing_not_started";
            return false;
        }

        if (nowMs <= 0 || nowMs < _startedAtMs)
        {
            error = "invalid_timestamp";
            return false;
        }

        if (nowMs > _expiresAtMs)
        {
            ResetToIdle();
            error = "pairing_expired";
            return false;
        }

        if (!ConstantTimeEqualsSas(_expectedSasCode, providedSas))
        {
            _failedAttempts++;
            if (_failedAttempts >= MaxFailedAttempts)
            {
                ResetToIdle();
                error = "sas_attempts_exceeded";
                return false;
            }
            error = "sas_mismatch";
            return false;
        }

        if (isLocal)
        {
            _localConfirmed = true;
        }
        else
        {
            _remoteConfirmed = true;
        }

        if (_localConfirmed && _remoteConfirmed)
        {
            State = MutualSasState.Paired;
            _expectedSasCode = null;
            _failedAttempts = 0;
        }

        return true;
    }

    private void ResetToIdle()
    {
        _expectedSasCode = null;
        _localConfirmed = false;
        _remoteConfirmed = false;
        _failedAttempts = 0;
        _startedAtMs = 0;
        _expiresAtMs = 0;
        State = MutualSasState.Idle;
    }
}
