using System.Runtime.InteropServices;
using Coval.Core.Protocol;

namespace Coval.Platform.Windows;

/// <summary>
/// Zero-reflection Win32 SendInput injector for cross-screen keyboard/mouse control
/// with emergency deadman key/button release (Ctrl+Alt+Esc and 800ms heartbeat timeout).
/// </summary>
public static partial class WindowsInputInjector
{
    private const uint InputMouse = 0;
    private const uint InputKeyboard = 1;

    private const uint MouseEventfMove = 0x0001;
    private const uint MouseEventfLeftDown = 0x0002;
    private const uint MouseEventfLeftUp = 0x0004;
    private const uint MouseEventfRightDown = 0x0008;
    private const uint MouseEventfRightUp = 0x0010;
    private const uint MouseEventfMiddleDown = 0x0020;
    private const uint MouseEventfMiddleUp = 0x0040;
    private const uint MouseEventfWheel = 0x0800;
    private const uint MouseEventfAbsolute = 0x8000;

    private const uint KeyEventfKeyUp = 0x0002;
    private const uint KeyEventfUnicode = 0x0004;

    private const int MaxUnicodeTextLength = 4096;
    private const int UnicodeBatchChars = 256;

    public static uint SendUnicodeText(string? text)
    {
        if (string.IsNullOrEmpty(text)) return 0;
        int limit = Math.Min(text.Length, MaxUnicodeTextLength);
        var batch = new List<Input>(UnicodeBatchChars * 2);
        uint totalSent = 0;
        int inputSize = Marshal.SizeOf<Input>();
        for (int i = 0; i < limit; i++)
        {
            char ch = text[i];
            if (char.IsHighSurrogate(ch))
            {
                if (i + 1 >= limit || !char.IsLowSurrogate(text[i + 1])) continue;
                if (batch.Count + 4 > UnicodeBatchChars * 2)
                {
                    totalSent += SendInput((uint)batch.Count, CollectionsMarshal.AsSpan(batch), inputSize);
                    batch.Clear();
                }
                batch.Add(BuildUnicodeInput(ch, down: true));
                batch.Add(BuildUnicodeInput(ch, down: false));
                char low = text[++i];
                batch.Add(BuildUnicodeInput(low, down: true));
                batch.Add(BuildUnicodeInput(low, down: false));
            }
            else if (char.IsLowSurrogate(ch)) continue;
            else
            {
                if (batch.Count + 2 > UnicodeBatchChars * 2)
                {
                    totalSent += SendInput((uint)batch.Count, CollectionsMarshal.AsSpan(batch), inputSize);
                    batch.Clear();
                }
                batch.Add(BuildUnicodeInput(ch, down: true));
                batch.Add(BuildUnicodeInput(ch, down: false));
            }
        }
        if (batch.Count > 0)
            totalSent += SendInput((uint)batch.Count, CollectionsMarshal.AsSpan(batch), inputSize);
        return totalSent;
    }

    public static uint SendKeyCombo(int virtualKey, bool ctrl = false, bool shift = false, bool alt = false)
    {
        if (virtualKey == 0) return 0;
        var list = new List<Input>(8);
        if (ctrl) list.Add(BuildKeyInput(ImeKeyMap.VkControl, true));
        if (shift) list.Add(BuildKeyInput(ImeKeyMap.VkShift, true));
        if (alt) list.Add(BuildKeyInput(ImeKeyMap.VkMenu, true));
        list.Add(BuildKeyInput(virtualKey, true));
        list.Add(BuildKeyInput(virtualKey, false));
        if (alt) list.Add(BuildKeyInput(ImeKeyMap.VkMenu, false));
        if (shift) list.Add(BuildKeyInput(ImeKeyMap.VkShift, false));
        if (ctrl) list.Add(BuildKeyInput(ImeKeyMap.VkControl, false));
        return SendInput((uint)list.Count, CollectionsMarshal.AsSpan(list), Marshal.SizeOf<Input>());
    }

    public static uint ApplyEvent(InputEventPayload evt)
    {
        switch (evt.Kind)
        {
            case "mouse_move":
                return SendMouseMove((int)MathF.Round(evt.Dx), (int)MathF.Round(evt.Dy), absolute: false);
            case "mouse_abs":
            {
                var (ax, ay) = InputEventCodec.ResolveAbsoluteU16(evt);
                return SendMouseMove(ax, ay, absolute: true);
            }
            case "mouse_btn":
            {
                if (InputEventCodec.HasExplicitAbsolutePosition(evt))
                {
                    var (ax, ay) = InputEventCodec.ResolveAbsoluteU16(evt);
                    SendMouseMove(ax, ay, absolute: true);
                }
                return SendMouseButton(evt.Code, evt.Down);
            }
            case "mouse_wheel":
                return SendMouseWheel((int)MathF.Round(evt.Dy));
            case "key_down":
                return SendKey(evt.Code, down: true);
            case "key_up":
                return SendKey(evt.Code, down: false);
            default:
                return 0;
        }
    }

    public static uint ReleaseAll(ReadOnlySpan<int> pressedKeys, ReadOnlySpan<int> pressedButtons)
    {
        int total = pressedKeys.Length + pressedButtons.Length;
        if (total == 0) return 0;

        var inputs = new Input[total];
        int idx = 0;
        foreach (int vk in pressedKeys)
        {
            inputs[idx++] = BuildKeyInput(vk, down: false);
        }
        foreach (int btn in pressedButtons)
        {
            inputs[idx++] = BuildMouseButtonInput(btn, down: false);
        }
        return SendInput((uint)inputs.Length, inputs, Marshal.SizeOf<Input>());
    }

    public static uint SendMouseMove(int dx, int dy, bool absolute)
    {
        var input = new Input
        {
            Type = InputMouse,
            Union = new InputUnion
            {
                Mouse = new MouseInput
                {
                    Dx = dx,
                    Dy = dy,
                    Flags = absolute ? (MouseEventfMove | MouseEventfAbsolute) : MouseEventfMove
                }
            }
        };
        return SendSingle(input);
    }

    public static uint SendMouseWheel(int delta)
    {
        var input = new Input
        {
            Type = InputMouse,
            Union = new InputUnion
            {
                Mouse = new MouseInput
                {
                    MouseData = unchecked((uint)delta),
                    Flags = MouseEventfWheel
                }
            }
        };
        return SendSingle(input);
    }

    public static uint SendMouseButton(int button, bool down) =>
        SendSingle(BuildMouseButtonInput(button, down));

    public static uint SendKey(int virtualKey, bool down) =>
        SendSingle(BuildKeyInput(virtualKey, down));

    private static Input BuildUnicodeInput(char ch, bool down) => new()
    {
        Type = InputKeyboard,
        Union = new InputUnion
        {
            Keyboard = new KeyboardInput
            {
                Vk = 0,
                Scan = ch,
                Flags = down ? KeyEventfUnicode : (KeyEventfUnicode | KeyEventfKeyUp)
            }
        }
    };

    private static Input BuildKeyInput(int virtualKey, bool down) => new()
    {
        Type = InputKeyboard,
        Union = new InputUnion
        {
            Keyboard = new KeyboardInput
            {
                Vk = (ushort)(virtualKey & 0xFFFF),
                Flags = down ? 0u : KeyEventfKeyUp
            }
        }
    };

    private static Input BuildMouseButtonInput(int button, bool down)
    {
        uint flags = InputEventCodec.NormalizeMouseButton(button) switch
        {
            InputEventCodec.MouseButtonRight => down ? MouseEventfRightDown : MouseEventfRightUp,
            InputEventCodec.MouseButtonMiddle => down ? MouseEventfMiddleDown : MouseEventfMiddleUp,
            _ => down ? MouseEventfLeftDown : MouseEventfLeftUp
        };
        return new Input
        {
            Type = InputMouse,
            Union = new InputUnion
            {
                Mouse = new MouseInput { Flags = flags }
            }
        };
    }

    private static uint SendSingle(Input input)
    {
        ReadOnlySpan<Input> arr = [input];
        return SendInput(1, arr, Marshal.SizeOf<Input>());
    }

    [LibraryImport("user32.dll", SetLastError = true)]
    private static partial uint SendInput(uint count, ReadOnlySpan<Input> inputs, int cbSize);

    [StructLayout(LayoutKind.Sequential)]
    private struct Input
    {
        public uint Type;
        public InputUnion Union;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct InputUnion
    {
        [FieldOffset(0)] public MouseInput Mouse;
        [FieldOffset(0)] public KeyboardInput Keyboard;
        [FieldOffset(0)] public HardwareInput Hardware;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MouseInput
    {
        public int Dx;
        public int Dy;
        public uint MouseData;
        public uint Flags;
        public uint Time;
        public nuint ExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct KeyboardInput
    {
        public ushort Vk;
        public ushort Scan;
        public uint Flags;
        public uint Time;
        public nuint ExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HardwareInput
    {
        public uint Msg;
        public ushort ParamL;
        public ushort ParamH;
    }
}
