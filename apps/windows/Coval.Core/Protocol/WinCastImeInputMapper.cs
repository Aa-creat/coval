namespace Coval.Core.Protocol;

/// <summary>
/// Pure, Win32-free virtual-key to logical-key/shortcut mapper and UTF-16 surrogate
/// pair accumulator used by <c>WinCastImeSink</c> when forwarding local Windows IME
/// and keyboard input to a remote Android screen-cast peer.
/// </summary>
public static class WinCastImeInputMapper
{
    public const int VkBack = 0x08;
    public const int VkTab = 0x09;
    public const int VkReturn = 0x0D;
    public const int VkShift = 0x10;
    public const int VkControl = 0x11;
    public const int VkMenu = 0x12;
    public const int VkEscape = 0x1B;
    public const int VkPageUp = 0x21;
    public const int VkPageDown = 0x22;
    public const int VkEnd = 0x23;
    public const int VkHome = 0x24;
    public const int VkLeft = 0x25;
    public const int VkUp = 0x26;
    public const int VkRight = 0x27;
    public const int VkDown = 0x28;
    public const int VkDelete = 0x2E;

    /// <summary>
    /// Maps a Windows virtual-key code and modifier state to a Coval logical key name
    /// and optional modifier list (<c>shift</c>, <c>ctrl</c>, <c>alt</c>).
    /// Ctrl-only editing shortcuts (without Alt/AltGr) resolve directly to semantic
    /// commands (<c>select_all</c>, <c>copy</c>, <c>cut</c>, <c>paste</c>, <c>undo</c>, <c>redo</c>).
    /// </summary>
    public static bool TryMapLogicalKey(
        int vk,
        bool ctrl,
        bool shift,
        bool alt,
        out string keyName,
        out string[]? modifiers)
    {
        modifiers = null;
        if (ctrl && !alt)
        {
            string? shortcut = vk switch
            {
                'A' => "select_all",
                'C' => "copy",
                'X' => "cut",
                'V' => "paste",
                'Z' => shift ? "redo" : "undo",
                'Y' => "redo",
                _ => null
            };
            if (shortcut is not null)
            {
                keyName = shortcut;
                return true;
            }
        }

        string? mapped = vk switch
        {
            VkBack => "backspace",
            VkDelete => "delete",
            VkReturn => "enter",
            VkTab => "tab",
            VkEscape => "esc",
            VkLeft => "left",
            VkRight => "right",
            VkUp => "up",
            VkDown => "down",
            VkHome => "home",
            VkEnd => "end",
            VkPageUp => "page_up",
            VkPageDown => "page_down",
            _ => null
        };
        if (mapped is null)
        {
            keyName = string.Empty;
            return false;
        }

        if (shift || ctrl || alt)
        {
            List<string> mods = new(3);
            if (shift) mods.Add("shift");
            if (ctrl) mods.Add("ctrl");
            if (alt) mods.Add("alt");
            modifiers = mods.ToArray();
        }

        keyName = mapped;
        return true;
    }
}

/// <summary>
/// Stateful UTF-16 <c>WM_CHAR</c> accumulator that combines valid surrogate pairs
/// (e.g., emoji or CJK Extension B characters), drops orphan low surrogates and control
/// characters, and resets cleanly when an IME composition string is committed.
/// </summary>
public struct WinCastImeCharAccumulator
{
    private char _pendingHighSurrogate;

    public bool HasPendingHighSurrogate => _pendingHighSurrogate != '\0';

    public void Reset() => _pendingHighSurrogate = '\0';

    public string? Feed(char ch)
    {
        if (char.IsHighSurrogate(ch))
        {
            _pendingHighSurrogate = ch;
            return null;
        }

        if (char.IsLowSurrogate(ch))
        {
            if (_pendingHighSurrogate != '\0')
            {
                string pair = new([_pendingHighSurrogate, ch]);
                _pendingHighSurrogate = '\0';
                return pair;
            }
            return null;
        }

        _pendingHighSurrogate = '\0';
        return char.IsControl(ch) ? null : ch.ToString();
    }
}
