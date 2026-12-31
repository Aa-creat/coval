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

    private string? _expectedSasCode;
    private string? _localDeviceId;
    private string? _remoteDeviceId;
    private long _expiresAtMs;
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
        var (first, second) = string.CompareOrdinal(id1, id2) <= 0 ? (id1, id2) : (id2, id1);
        var transcript = $"{SasDomainPrefix}|{first}|{second}|{sessionNonce.Trim()}";
        var transcriptBytes = Encoding.UTF8.GetBytes(transcript);

        Span<byte> mac = stackalloc byte[32];
        HMACSHA256.HashData(pairSecret, transcriptBytes, mac);

        uint value =
            ((uint)(mac[0] & 0x7F) << 24) |
            ((uint)mac[1] << 16) |
            ((uint)mac[2] << 8) |
            mac[3];
        var code = value % 1_000_000u;
        return code.ToString("D6");
    }

    public static bool ConstantTimeEqualsSas(string? a, string? b)
    {
        if (string.IsNullOrEmpty(a) || string.IsNullOrEmpty(b) || a.Length != 6 || b.Length != 6)
        {
            return false;
        }

        Span<byte> ba = stackalloc byte[6];
        Span<byte> bb = stackalloc byte[6];
        if (Encoding.ASCII.GetBytes(a, ba) != 6 || Encoding.ASCII.GetBytes(b, bb) != 6)
        {
            return false;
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
        if (State == MutualSasState.Revoked)
        {
            throw new InvalidOperationException("Cannot start pairing on a revoked state machine.");
        }

        if (nowMs <= 0 || timeoutMs <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(timeoutMs), "nowMs and timeoutMs must be positive.");
        }

        var sas = DeriveSixDigitSas(pairSecret, localDeviceId, remoteDeviceId, sessionNonce);
        _expectedSasCode = sas;
        _localDeviceId = localDeviceId.Trim();
        _remoteDeviceId = remoteDeviceId.Trim();
        _expiresAtMs = checked(nowMs + timeoutMs);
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
            return true;
        }

        if (State != MutualSasState.AwaitingMutualConfirm || _expectedSasCode is null)
        {
            error = "pairing_not_started";
            return false;
        }

        if (nowMs > _expiresAtMs)
        {
            _expectedSasCode = null;
            _localConfirmed = false;
            _remoteConfirmed = false;
            State = MutualSasState.Idle;
            error = "pairing_expired";
            return false;
        }

        if (!ConstantTimeEqualsSas(_expectedSasCode, providedSas))
        {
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
        }

        return true;
    }
}
