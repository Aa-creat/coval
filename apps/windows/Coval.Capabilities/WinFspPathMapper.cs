using System.Security.Cryptography;
using System.Text;
using Coval.Core.Protocol;
using Coval.Core.Vfs;

namespace Coval.Capabilities;

/// <summary>
/// Session-scoped bidirectional path mapper for WinFsp (strictly no U+F000 PUA tofu boxes).
/// Decoupled from the 3s directory cache: holds up to 10,000 stable entries per device session,
/// disambiguates same-directory sanitization collisions with a deterministic 4-hex suffix,
/// and supports cold-path parent listing recovery when direct Open hits ENOENT.
/// </summary>
public sealed class WinFspPathMapper
{
    private const int MaxEntries = 50_000;
    private readonly object _lock = new();
    private readonly LinkedList<PathMappingEntry> _lru = new();
    private readonly Dictionary<string, LinkedListNode<PathMappingEntry>> _winToPosix = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, LinkedListNode<PathMappingEntry>> _posixToWin = new(StringComparer.Ordinal);

    private static readonly HashSet<string> NoiseNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "$RECYCLE.BIN",
        "System Volume Information",
        "desktop.ini",
        "autorun.inf",
        "Thumbs.db",
        "folder.jpg",
        "folder.gif"
    };

    public static bool IsSystemNoisePath(string winPath)
    {
        if (string.IsNullOrEmpty(winPath) || winPath == "\\") return false;
        if (winPath.Contains(':')) return true; // Short-circuit NTFS Alternate Data Streams (e.g. :Zone.Identifier, :$DATA)
        string trimmed = winPath.Trim('\\');
        if (string.IsNullOrEmpty(trimmed)) return false;
        string[] parts = trimmed.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        foreach (string seg in parts)
        {
            if (NoiseNames.Contains(seg)) return true;
        }
        return false;
    }

    public static bool HasSanitizedCandidateChars(string winPath) => winPath.Contains('_');

    /// <summary>
    /// Registers an entire directory's remote entries, assigning deterministic sanitized display names
    /// and appending a 4-char SHA-256 hex suffix whenever two distinct POSIX names collide.
    /// </summary>
    public List<(string WinName, VfsEntryDto Entry)> RegisterDirectoryEntries(string parentWinPath, IReadOnlyList<VfsEntryDto> entries)
    {
        string normParentWin = NormalizeWinPath(parentWinPath);
        var sanitizedCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var baseNames = new string[entries.Count];
        for (int i = 0; i < entries.Count; i++)
        {
            string s = FileIdentityCodec.SanitizeNtfsDisplayName(entries[i].Name);
            baseNames[i] = s;
            sanitizedCounts[s] = sanitizedCounts.TryGetValue(s, out int c) ? c + 1 : 1;
        }

        var result = new List<(string WinName, VfsEntryDto Entry)>(entries.Count);
        lock (_lock)
        {
            for (int i = 0; i < entries.Count; i++)
            {
                VfsEntryDto e = entries[i];
                string winName = baseNames[i];
                if (sanitizedCounts[winName] > 1)
                {
                    winName = AppendDeterministicHashSuffix(winName, e.PosixPath);
                }
                string fullWin = normParentWin == "\\" ? "\\" + winName : normParentWin + "\\" + winName;
                UpsertLocked(fullWin, e.PosixPath);
                result.Add((winName, e));
            }
        }
        return result;
    }

    public string ResolveWinToPosix(string winPath)
    {
        string norm = NormalizeWinPath(winPath);
        if (norm == "\\") return "/";
        lock (_lock)
        {
            if (_winToPosix.TryGetValue(norm, out var node))
            {
                TouchLocked(node);
                return node.Value.PosixPath;
            }
        }
        return ClipboardGuard.NormalizeSafePosixPath(norm.Replace('\\', '/'));
    }

    /// <summary>
    /// Resolves a remote POSIX path back to its registered Windows display path (preserving
    /// sanitized or hash-disambiguated names), falling back to NTFS-sanitized segment conversion when unmapped.
    /// </summary>
    public string ResolvePosixToWin(string posixPath)
    {
        string normPosix = VfsChangeTracker.NormalizePosix(posixPath);
        if (normPosix == "/") return "\\";
        lock (_lock)
        {
            if (_posixToWin.TryGetValue(normPosix, out var exact))
            {
                TouchLocked(exact);
                return exact.Value.WinPath;
            }
            // Walk ancestor prefixes so children under a sanitized/disambiguated directory resolve cleanly.
            int slash = normPosix.LastIndexOf('/');
            while (slash > 0)
            {
                string prefix = normPosix[..slash];
                if (_posixToWin.TryGetValue(prefix, out var parentNode))
                {
                    TouchLocked(parentNode);
                    string suffix = SanitizeRelativePosixSegments(normPosix[(slash + 1)..]);
                    return NormalizeWinPath(parentNode.Value.WinPath + "\\" + suffix);
                }
                slash = normPosix.LastIndexOf('/', slash - 1);
            }
        }
        return NormalizeWinPath(SanitizeRelativePosixSegments(normPosix));
    }

    private static string SanitizeRelativePosixSegments(string relPosix)
    {
        string[] parts = relPosix.Split('/', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < parts.Length; i++)
        {
            parts[i] = FileIdentityCodec.SanitizeNtfsDisplayName(parts[i]);
        }
        return string.Join('\\', parts);
    }

    public void OnDelete(string winPath)
    {
        string norm = NormalizeWinPath(winPath);
        lock (_lock) { RemoveByWinLocked(norm); }
    }

    public int InvalidateDirectory(string parentWinPath)
    {
        string normParent = NormalizeWinPath(parentWinPath);
        string prefix = normParent == "\\" ? "\\" : normParent + "\\";
        int removed = 0;
        lock (_lock)
        {
            var victims = _winToPosix.Keys
                .Where(k => k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                .ToList();
            foreach (string key in victims)
            {
                if (_winToPosix.TryGetValue(key, out var node))
                {
                    RemoveNodeLocked(node);
                    removed++;
                }
            }
        }
        return removed;
    }

    public void OnRename(string oldWinPath, string newWinPath, string newPosixPath, bool isDirectory = false)
    {
        string normOld = NormalizeWinPath(oldWinPath);
        string normNew = NormalizeWinPath(newWinPath);
        if (isDirectory) InvalidateDirectory(normOld);
        lock (_lock)
        {
            RemoveByWinLocked(normOld);
            UpsertLocked(normNew, newPosixPath);
        }
    }

    public void Clear()
    {
        lock (_lock)
        {
            _lru.Clear();
            _winToPosix.Clear();
            _posixToWin.Clear();
        }
    }

    public static string NormalizeWinPath(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw == "\\" || raw == "/") return "\\";
        string s = raw.Replace('/', '\\').TrimEnd('\\');
        return s.StartsWith('\\') ? s : "\\" + s;
    }

    public static string GetParentWinPath(string winPath)
    {
        string norm = NormalizeWinPath(winPath);
        if (norm == "\\") return "\\";
        int idx = norm.LastIndexOf('\\');
        return idx <= 0 ? "\\" : norm[..idx];
    }

    private static string AppendDeterministicHashSuffix(string sanitizedName, string rawPosixPath)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(rawPosixPath));
        string suffix = "_" + Convert.ToHexStringLower(hash.AsSpan(0, 2));
        int dot = sanitizedName.LastIndexOf('.');
        return dot > 0 ? sanitizedName[..dot] + suffix + sanitizedName[dot..] : sanitizedName + suffix;
    }

    private void UpsertLocked(string winPath, string posixPath)
    {
        if (_winToPosix.TryGetValue(winPath, out var existingWin))
        {
            if (existingWin.Value.PosixPath == posixPath) { TouchLocked(existingWin); return; }
            RemoveNodeLocked(existingWin);
        }
        if (_posixToWin.TryGetValue(posixPath, out var existingPosix))
        {
            RemoveNodeLocked(existingPosix);
        }
        var node = _lru.AddFirst(new PathMappingEntry(winPath, posixPath));
        _winToPosix[winPath] = node;
        _posixToWin[posixPath] = node;
        while (_lru.Count > MaxEntries)
        {
            RemoveNodeLocked(_lru.Last!);
        }
    }

    private void TouchLocked(LinkedListNode<PathMappingEntry> node)
    {
        _lru.Remove(node);
        _lru.AddFirst(node);
    }

    private void RemoveByWinLocked(string winPath)
    {
        if (_winToPosix.TryGetValue(winPath, out var node)) RemoveNodeLocked(node);
    }

    private void RemoveNodeLocked(LinkedListNode<PathMappingEntry> node)
    {
        _lru.Remove(node);
        _winToPosix.Remove(node.Value.WinPath);
        _posixToWin.Remove(node.Value.PosixPath);
    }

    private sealed record PathMappingEntry(string WinPath, string PosixPath);
}
