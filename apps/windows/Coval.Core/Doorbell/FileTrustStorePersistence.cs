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

    private static readonly HashSet<string> ReservedWindowsDeviceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };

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
                using (var stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    using (var writer = new StreamWriter(stream, Utf8NoBom, bufferSize: 1024, leaveOpen: true))
                    {
                        writer.Write(content);
                        writer.Flush();
                    }

                    stream.Flush(flushToDisk: true);
                }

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
        if (trimmed is "." or ".." ||
            trimmed.EndsWith('.') ||
            trimmed.Contains(Path.DirectorySeparatorChar) ||
            trimmed.Contains(Path.AltDirectorySeparatorChar) ||
            trimmed.Contains('/') ||
            trimmed.Contains('\\') ||
            trimmed.Contains(':') ||
            trimmed.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 ||
            HasInvalidWindowsFileNameChar(trimmed) ||
            !string.Equals(Path.GetFileName(trimmed), trimmed, StringComparison.Ordinal))
        {
            throw new ArgumentException($"{paramName} must be a valid plain file name.", paramName);
        }

        string baseName = trimmed.Split('.')[0];
        if (ReservedWindowsDeviceNames.Contains(baseName))
        {
            throw new ArgumentException($"{paramName} must not use a reserved Windows device name.", paramName);
        }

        return trimmed;
    }

    private static bool HasInvalidWindowsFileNameChar(string value)
    {
        foreach (char c in value)
        {
            if (c < 0x20 || c is '<' or '>' or '"' or '|' or '?' or '*')
                return true;
        }
        return false;
    }
}
