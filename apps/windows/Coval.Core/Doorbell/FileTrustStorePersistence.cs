using System.Text;
using Coval.Core.Security;

namespace Coval.Core.Doorbell;

/// <summary>
/// Atomic file-backed <see cref="ITrustStorePersistence"/> storing deterministically serialized
/// trusted and revoked peer snapshots under a dedicated directory (#173, #116, #133).
/// </summary>
public sealed class FileTrustStorePersistence : ITrustStorePersistence
{
    public const string DefaultTrustedFileName = "trusted-peers.txt";
    public const string DefaultRevokedFileName = "revoked-peers.txt";

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly object _ioGate = new();
    private readonly string _directoryPath;
    private readonly string _trustedFilePath;
    private readonly string _revokedFilePath;

    public FileTrustStorePersistence(
        string directoryPath,
        string trustedFileName = DefaultTrustedFileName,
        string revokedFileName = DefaultRevokedFileName)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
            throw new ArgumentException("directoryPath must not be empty.", nameof(directoryPath));
        string safeTrusted = ValidateFileName(trustedFileName, nameof(trustedFileName));
        string safeRevoked = ValidateFileName(revokedFileName, nameof(revokedFileName));
        if (string.Equals(safeTrusted, safeRevoked, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("trustedFileName and revokedFileName must be distinct.", nameof(revokedFileName));

        _directoryPath = Path.GetFullPath(directoryPath.Trim());
        _trustedFilePath = Path.Combine(_directoryPath, safeTrusted);
        _revokedFilePath = Path.Combine(_directoryPath, safeRevoked);
    }

    public string DirectoryPath => _directoryPath;
    public string TrustedFilePath => _trustedFilePath;
    public string RevokedFilePath => _revokedFilePath;

    public void SaveTrusted(string serializedTrusted)
    {
        ArgumentNullException.ThrowIfNull(serializedTrusted);
        WriteAtomicUtf8(_trustedFilePath, serializedTrusted);
    }

    public void SaveRevoked(string serializedRevoked)
    {
        ArgumentNullException.ThrowIfNull(serializedRevoked);
        WriteAtomicUtf8(_revokedFilePath, serializedRevoked);
    }

    public string ReadTrustedRaw()
    {
        lock (_ioGate)
        {
            return File.Exists(_trustedFilePath)
                ? File.ReadAllText(_trustedFilePath, Utf8NoBom)
                : string.Empty;
        }
    }

    public string ReadRevokedRaw()
    {
        lock (_ioGate)
        {
            return File.Exists(_revokedFilePath)
                ? File.ReadAllText(_revokedFilePath, Utf8NoBom)
                : string.Empty;
        }
    }

    /// <summary>
    /// Loads persisted trusted and revoked snapshots into <paramref name="trustStore"/>.
    /// Revoked entries are loaded after trusted entries so any overlapping ID remains revoked
    /// (fail-closed).
    /// </summary>
    public void LoadInto(TrustStore trustStore, long loadedAtMonoMs)
    {
        ArgumentNullException.ThrowIfNull(trustStore);

        string trustedText;
        string revokedText;
        lock (_ioGate)
        {
            trustedText = File.Exists(_trustedFilePath)
                ? File.ReadAllText(_trustedFilePath, Utf8NoBom)
                : string.Empty;
            revokedText = File.Exists(_revokedFilePath)
                ? File.ReadAllText(_revokedFilePath, Utf8NoBom)
                : string.Empty;
        }

        IReadOnlyList<TrustedPeerRecord> trusted = TrustStoreCodec.DeserializeTrusted(trustedText, loadedAtMonoMs);
        IReadOnlyList<string> revoked = TrustStoreCodec.DeserializeRevoked(revokedText);
        var revokedSet = new HashSet<string>(revoked, StringComparer.Ordinal);

        foreach (TrustedPeerRecord peer in trusted)
        {
            if (revokedSet.Contains(peer.DeviceId))
                continue;
            trustStore.Trust(peer.DeviceId, peer.DisplayName, peer.PairedAtMonoMs, peer.PairSecretHex);
        }

        trustStore.LoadRevoked(revoked);
    }

    private void WriteAtomicUtf8(string targetPath, string content)
    {
        lock (_ioGate)
        {
            Directory.CreateDirectory(_directoryPath);
            string tempPath = Path.Combine(
                _directoryPath,
                $".{Path.GetFileName(targetPath)}.{Guid.NewGuid():N}.tmp");
            try
            {
                File.WriteAllText(tempPath, content, Utf8NoBom);
                File.Move(tempPath, targetPath, overwrite: true);
            }
            finally
            {
                if (File.Exists(tempPath))
                {
                    try { File.Delete(tempPath); } catch { /* Best-effort cleanup of abandoned temp file. */ }
                }
            }
        }
    }

    private static string ValidateFileName(string fileName, string paramName)
    {
        if (string.IsNullOrWhiteSpace(fileName))
            throw new ArgumentException($"{paramName} must not be empty.", paramName);
        string trimmed = fileName.Trim();
        if (trimmed.Contains(Path.DirectorySeparatorChar) ||
            trimmed.Contains(Path.AltDirectorySeparatorChar) ||
            trimmed.Contains("..", StringComparison.Ordinal))
        {
            throw new ArgumentException($"{paramName} must be a plain file name without path separators.", paramName);
        }
        return trimmed;
    }
}
