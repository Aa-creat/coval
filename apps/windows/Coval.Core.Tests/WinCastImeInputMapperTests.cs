using Coval.Core.Protocol;
using Xunit;

namespace Coval.Core.Tests;

public sealed class WinCastImeInputMapperTests
{
    [Theory]
    [InlineData('A', false, "select_all")]
    [InlineData('C', false, "copy")]
    [InlineData('X', false, "cut")]
    [InlineData('V', false, "paste")]
    [InlineData('Z', false, "undo")]
    [InlineData('Z', true, "redo")]
    [InlineData('Y', false, "redo")]
    public void TryMapLogicalKey_MapsCtrlShortcutsWithoutAlt(int vk, bool shift, string expected)
    {
        bool ok = WinCastImeInputMapper.TryMapLogicalKey(vk, ctrl: true, shift: shift, alt: false, out string keyName, out string[]? mods);
        Assert.True(ok);
        Assert.Equal(expected, keyName);
        Assert.Null(mods);
    }

    [Fact]
    public void TryMapLogicalKey_SuppressesCtrlShortcutsWhenAltIsHeld()
    {
        bool ok = WinCastImeInputMapper.TryMapLogicalKey('C', ctrl: true, shift: false, alt: true, out string keyName, out string[]? mods);
        Assert.False(ok);
        Assert.Equal(string.Empty, keyName);
        Assert.Null(mods);
    }

    [Theory]
    [InlineData(WinCastImeInputMapper.VkBack, "backspace")]
    [InlineData(WinCastImeInputMapper.VkDelete, "delete")]
    [InlineData(WinCastImeInputMapper.VkReturn, "enter")]
    [InlineData(WinCastImeInputMapper.VkTab, "tab")]
    [InlineData(WinCastImeInputMapper.VkEscape, "esc")]
    [InlineData(WinCastImeInputMapper.VkLeft, "left")]
    [InlineData(WinCastImeInputMapper.VkRight, "right")]
    [InlineData(WinCastImeInputMapper.VkUp, "up")]
    [InlineData(WinCastImeInputMapper.VkDown, "down")]
    [InlineData(WinCastImeInputMapper.VkHome, "home")]
    [InlineData(WinCastImeInputMapper.VkEnd, "end")]
    [InlineData(WinCastImeInputMapper.VkPageUp, "page_up")]
    [InlineData(WinCastImeInputMapper.VkPageDown, "page_down")]
    public void TryMapLogicalKey_MapsNavigationAndEditingKeys(int vk, string expected)
    {
        bool ok = WinCastImeInputMapper.TryMapLogicalKey(vk, ctrl: false, shift: false, alt: false, out string keyName, out string[]? mods);
        Assert.True(ok);
        Assert.Equal(expected, keyName);
        Assert.Null(mods);
    }

    [Fact]
    public void TryMapLogicalKey_EmitsModifiersInCanonicalOrder()
    {
        bool ok = WinCastImeInputMapper.TryMapLogicalKey(
            WinCastImeInputMapper.VkLeft, ctrl: true, shift: true, alt: true,
            out string keyName, out string[]? mods);
        Assert.True(ok);
        Assert.Equal("left", keyName);
        Assert.Equal(new[] { "shift", "ctrl", "alt" }, mods);
    }

    [Fact]
    public void TryMapLogicalKey_ReturnsFalseForPlainLettersWithoutCtrl()
    {
        Assert.False(WinCastImeInputMapper.TryMapLogicalKey('A', ctrl: false, shift: false, alt: false, out _, out _));
        Assert.False(WinCastImeInputMapper.TryMapLogicalKey('A', ctrl: false, shift: true, alt: false, out _, out _));
    }

    [Fact]
    public void CharAccumulator_CombinesValidUtf16SurrogatePair()
    {
        WinCastImeCharAccumulator acc = default;
        const string rocket = "\U0001F680"; // 🚀
        Assert.Null(acc.Feed(rocket[0]));
        Assert.True(acc.HasPendingHighSurrogate);
        Assert.Equal(rocket, acc.Feed(rocket[1]));
        Assert.False(acc.HasPendingHighSurrogate);
    }

    [Fact]
    public void CharAccumulator_IgnoresOrphanLowSurrogateAndControlChars()
    {
        WinCastImeCharAccumulator acc = default;
        const string rocket = "\U0001F680";
        Assert.Null(acc.Feed(rocket[1]));
        Assert.Null(acc.Feed('\r'));
        Assert.Null(acc.Feed('\n'));
        Assert.Null(acc.Feed('\b'));
        Assert.Equal("A", acc.Feed('A'));
        Assert.Equal("中", acc.Feed('中'));
    }

    [Fact]
    public void CharAccumulator_ResetAndNonSurrogateClearPendingHighSurrogate()
    {
        WinCastImeCharAccumulator acc = default;
        const string rocket = "\U0001F680";

        Assert.Null(acc.Feed(rocket[0]));
        acc.Reset();
        Assert.False(acc.HasPendingHighSurrogate);
        Assert.Null(acc.Feed(rocket[1]));

        // High surrogate followed by BMP char drops stale high surrogate and commits BMP char
        Assert.Null(acc.Feed(rocket[0]));
        Assert.Equal("x", acc.Feed('x'));
        Assert.False(acc.HasPendingHighSurrogate);

        // Consecutive high surrogates keep the latest one
        const string smile = "\U0001F600";
        Assert.Null(acc.Feed(rocket[0]));
        Assert.Null(acc.Feed(smile[0]));
        Assert.Equal(smile, acc.Feed(smile[1]));
    }
}
