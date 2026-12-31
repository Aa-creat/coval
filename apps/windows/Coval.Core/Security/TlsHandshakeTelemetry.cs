using System.Net.Security;
using System.Security.Authentication;
using System.Text;

namespace Coval.Core.Security;

/// <summary>
/// Classified TLS key-exchange NamedGroup / hybrid post-quantum KEM (#133).
/// </summary>
public sealed record TlsKeyExchangeClassification(
    string CanonicalName,
    bool IsPqcHybrid,
    bool IsKnown);

/// <summary>
/// Sanitized snapshot of a negotiated TLS session suitable for diagnostic logs without
/// recording tokens, raw IP addresses, or secret key material.
/// </summary>
public sealed record TlsHandshakeSnapshot(
    string Protocol,
    string CipherSuite,
    string KeyExchangeGroup,
    bool IsTls13,
    bool IsPqcHybrid,
    string? PeerShortFingerprint);

/// <summary>
/// Zero-reflection TLS 1.3 enforcement and PQC hybrid key-exchange (<c>X25519MLKEM768</c> /
/// <c>SecP256r1MLKEM768</c>) observability helper symmetric with Android <c>TlsHandshakeTelemetry</c>
/// (#133, #115).
/// </summary>
public static class TlsHandshakeTelemetry
{
    public const string Tls13 = "TLSv1.3";
    public const string Unknown = "unknown";

    // IANA TLS Supported Groups Registry (RFC 8446 + draft-ietf-tls-ecdhe-mlkem)
    public const int GroupIdSecp256r1 = 0x0017;
    public const int GroupIdSecp384r1 = 0x0018;
    public const int GroupIdX25519 = 0x001D;
    public const int GroupIdSecp256r1MlKem768 = 0x11EB;
    public const int GroupIdX25519MlKem768 = 0x11EC;
    public const int GroupIdSecp384r1MlKem1024 = 0x11ED;
    public const int GroupIdX25519Kyber768Draft00 = 0x6399;

    public static TlsKeyExchangeClassification ClassifyGroup(string? rawGroup, int? ianaGroupId = null)
    {
        if (ianaGroupId.HasValue)
        {
            switch (ianaGroupId.Value)
            {
                case GroupIdX25519MlKem768:
                    return new TlsKeyExchangeClassification("X25519MLKEM768", IsPqcHybrid: true, IsKnown: true);
                case GroupIdSecp256r1MlKem768:
                    return new TlsKeyExchangeClassification("SecP256r1MLKEM768", IsPqcHybrid: true, IsKnown: true);
                case GroupIdSecp384r1MlKem1024:
                    return new TlsKeyExchangeClassification("SecP384r1MLKEM1024", IsPqcHybrid: true, IsKnown: true);
                case GroupIdX25519Kyber768Draft00:
                    return new TlsKeyExchangeClassification("X25519Kyber768Draft00", IsPqcHybrid: true, IsKnown: true);
                case GroupIdX25519:
                    return new TlsKeyExchangeClassification("X25519", IsPqcHybrid: false, IsKnown: true);
                case GroupIdSecp256r1:
                    return new TlsKeyExchangeClassification("secp256r1", IsPqcHybrid: false, IsKnown: true);
                case GroupIdSecp384r1:
                    return new TlsKeyExchangeClassification("secp384r1", IsPqcHybrid: false, IsKnown: true);
            }
        }

        string cleaned = SanitizeToken(rawGroup);
        if (string.Equals(cleaned, Unknown, StringComparison.Ordinal))
        {
            return new TlsKeyExchangeClassification(Unknown, IsPqcHybrid: false, IsKnown: false);
        }

        string compact = CompactLowerAlnum(cleaned);
        return compact switch
        {
            "x25519mlkem768" or "mlkem768x25519" =>
                new TlsKeyExchangeClassification("X25519MLKEM768", IsPqcHybrid: true, IsKnown: true),
            "secp256r1mlkem768" or "p256mlkem768" =>
                new TlsKeyExchangeClassification("SecP256r1MLKEM768", IsPqcHybrid: true, IsKnown: true),
            "secp384r1mlkem1024" or "p384mlkem1024" =>
                new TlsKeyExchangeClassification("SecP384r1MLKEM1024", IsPqcHybrid: true, IsKnown: true),
            "x25519kyber768draft00" or "x25519kyber768" =>
                new TlsKeyExchangeClassification("X25519Kyber768Draft00", IsPqcHybrid: true, IsKnown: true),
            "x25519" =>
                new TlsKeyExchangeClassification("X25519", IsPqcHybrid: false, IsKnown: true),
            "secp256r1" or "p256" or "prime256v1" =>
                new TlsKeyExchangeClassification("secp256r1", IsPqcHybrid: false, IsKnown: true),
            "secp384r1" or "p384" =>
                new TlsKeyExchangeClassification("secp384r1", IsPqcHybrid: false, IsKnown: true),
            _ when compact.Contains("mlkem", StringComparison.Ordinal) || compact.Contains("kyber", StringComparison.Ordinal) =>
                new TlsKeyExchangeClassification(cleaned, IsPqcHybrid: true, IsKnown: false),
            _ =>
                new TlsKeyExchangeClassification(cleaned, IsPqcHybrid: false, IsKnown: false),
        };
    }

    public static TlsHandshakeSnapshot FromNegotiated(
        string? protocol,
        string? cipherSuite,
        string? keyExchangeGroup = null,
        int? ianaGroupId = null,
        string? peerDeviceId = null)
    {
        string normProto = SanitizeToken(protocol);
        string normCipher = SanitizeToken(cipherSuite);
        var group = ClassifyGroup(keyExchangeGroup, ianaGroupId);
        bool isTls13 = string.Equals(normProto, Tls13, StringComparison.OrdinalIgnoreCase)
            || string.Equals(normProto, "Tls13", StringComparison.OrdinalIgnoreCase);

        return new TlsHandshakeSnapshot(
            Protocol: isTls13 ? Tls13 : normProto,
            CipherSuite: normCipher,
            KeyExchangeGroup: group.CanonicalName,
            IsTls13: isTls13,
            IsPqcHybrid: isTls13 && group.IsPqcHybrid,
            PeerShortFingerprint: FormatPeerFingerprint(peerDeviceId));
    }

    public static TlsHandshakeSnapshot FromSslProtocol(
        SslProtocols protocol,
        TlsCipherSuite? cipherSuite,
        string? keyExchangeGroup = null,
        int? ianaGroupId = null,
        string? peerDeviceId = null)
    {
        string protoName = protocol switch
        {
            SslProtocols.Tls13 => Tls13,
            SslProtocols.Tls12 => "TLSv1.2",
            _ => protocol.ToString(),
        };
        return FromNegotiated(
            protocol: protoName,
            cipherSuite: cipherSuite?.ToString(),
            keyExchangeGroup: keyExchangeGroup,
            ianaGroupId: ianaGroupId,
            peerDeviceId: peerDeviceId);
    }

    /// <summary>
    /// Fails closed if a peer or transport downgraded below TLS 1.3 (#133, #115 §4.2).
    /// </summary>
    public static void EnsureTls13(TlsHandshakeSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (!snapshot.IsTls13)
        {
            throw new InvalidOperationException(
                $"Refusing non-TLS 1.3 handshake (negotiated protocol={snapshot.Protocol}).");
        }
    }

    public static string FormatBlackBoxLine(TlsHandshakeSnapshot snapshot, string role)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        string safeRole = SanitizeToken(role);
        string peer = snapshot.PeerShortFingerprint ?? "none";
        string pqc = snapshot.IsPqcHybrid ? "true" : "false";
        return $"tls_handshake role={safeRole} tls={snapshot.Protocol} " +
               $"cipher={snapshot.CipherSuite} group={snapshot.KeyExchangeGroup} " +
               $"pqc_hybrid={pqc} peer={peer}";
    }

    private static string? FormatPeerFingerprint(string? peerDeviceId)
    {
        if (string.IsNullOrWhiteSpace(peerDeviceId)) return null;
        var sb = new StringBuilder(8);
        foreach (char ch in peerDeviceId.Trim())
        {
            if (char.IsAsciiLetterOrDigit(ch))
            {
                sb.Append(char.ToUpperInvariant(ch));
                if (sb.Length == 8) break;
            }
        }
        if (sb.Length == 0) return null;
        return sb.Length >= 8
            ? $"{sb.ToString(0, 4)}-{sb.ToString(4, 4)}"
            : sb.ToString();
    }

    private static string SanitizeToken(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return Unknown;
        var sb = new StringBuilder(Math.Min(raw.Length, 64));
        foreach (char ch in raw.Trim())
        {
            if (ch >= 0x21 && ch <= 0x7E && ch != '=')
            {
                sb.Append(ch);
                if (sb.Length == 64) break;
            }
        }
        return sb.Length == 0 ? Unknown : sb.ToString();
    }

    private static string CompactLowerAlnum(string input)
    {
        var sb = new StringBuilder(input.Length);
        foreach (char ch in input)
        {
            if (char.IsAsciiLetterOrDigit(ch))
            {
                sb.Append(char.ToLowerInvariant(ch));
            }
        }
        return sb.ToString();
    }
}
