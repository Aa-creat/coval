using System.Text;
using System.Text.Json;
using Coval.Core.Protocol;

namespace Coval.Core.Diagnostics;

public sealed class BlackBoxLogger
{
    public const long MaxTotalBytes = 10L * 1024 * 1024; // 10 MB ceiling
    private const long SegmentBytes = MaxTotalBytes / 2;

    private static readonly HashSet<string> ForbiddenDetailKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "clipboard", "clipboardText", "fileName", "path", "posixPath",
        "notificationBody", "secret", "token", "fcmToken", "kQr", "privateKey", "pairKey"
    };

    private readonly object _gate = new();
    private readonly string _directory;
    private readonly string _activeFile;
    private readonly string _archiveFile;
    private long _seq;

    public BlackBoxLogger(string directory)
    {
        _directory = directory;
        Directory.CreateDirectory(directory);
        _activeFile = Path.Combine(directory, "coval-blackbox.current.jsonl");
        _archiveFile = Path.Combine(directory, "coval-blackbox.prev.jsonl");
    }

    public DiagnosticEvent Log(
        long monoMs,
        string level,
        string subsystem,
        string eventName,
        string? peerDeviceId = null,
        string? errorCode = null,
        IReadOnlyDictionary<string, string>? details = null)
    {
        string? prefix = FormatPeerPrefix(peerDeviceId);
        var sanitized = new Dictionary<string, string>(StringComparer.Ordinal);
        if (details is not null)
        {
            foreach (KeyValuePair<string, string> kv in details)
            {
                if (!ForbiddenDetailKeys.Contains(kv.Key))
                {
                    sanitized[kv.Key] = kv.Value.Length > 128 ? kv.Value[..128] : kv.Value;
                }
            }
        }

        lock (_gate)
        {
            long seq = ++_seq;
            var evt = new DiagnosticEvent(seq, monoMs, level, subsystem, eventName, prefix, errorCode, sanitized);
            string line = JsonSerializer.Serialize(evt, CovalJsonContext.Default.DiagnosticEvent) + "\n";
            byte[] bytes = Encoding.UTF8.GetBytes(line);

            RotateIfNeeded(bytes.Length);
            using var fs = new FileStream(_activeFile, FileMode.Append, FileAccess.Write, FileShare.Read);
            fs.Write(bytes);
            return evt;
        }
    }

    public string ExportCombinedJsonl()
    {
        lock (_gate)
        {
            var sb = new StringBuilder();
            if (File.Exists(_archiveFile))
            {
                sb.Append(File.ReadAllText(_archiveFile, Encoding.UTF8));
            }
            if (File.Exists(_activeFile))
            {
                sb.Append(File.ReadAllText(_activeFile, Encoding.UTF8));
            }
            return sb.ToString();
        }
    }

    public long CurrentTotalSizeBytes()
    {
        lock (_gate)
        {
            long total = 0;
            if (File.Exists(_activeFile)) total += new FileInfo(_activeFile).Length;
            if (File.Exists(_archiveFile)) total += new FileInfo(_archiveFile).Length;
            return total;
        }
    }

    private void RotateIfNeeded(int incomingBytes)
    {
        if (!File.Exists(_activeFile)) return;
        long len = new FileInfo(_activeFile).Length;
        if (len + incomingBytes <= SegmentBytes) return;

        if (File.Exists(_archiveFile))
        {
            File.Delete(_archiveFile);
        }
        File.Move(_activeFile, _archiveFile);
    }

    private static string? FormatPeerPrefix(string? peerDeviceId)
    {
        if (string.IsNullOrWhiteSpace(peerDeviceId)) return null;
        string clean = peerDeviceId.Trim().ToLowerInvariant();
        return clean.Length >= 12 ? clean[..12] : clean;
    }
}
