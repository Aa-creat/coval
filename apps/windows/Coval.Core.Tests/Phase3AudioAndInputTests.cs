using System.Text.Json;
using Coval.Core.Media;
using Coval.Core.Protocol;
using Xunit;

namespace Coval.Core.Tests;

public sealed class Phase3AudioAndInputTests
{
    [Fact]
    public async Task CvmdAudioFrame_RoundTrip_PreservesSampleRateChannelsAndPayload()
    {
        byte[] pcm = new byte[3840];
        for (int i = 0; i < pcm.Length; i++) pcm[i] = (byte)(i & 0xFF);

        CvmdVideoFrame frame = CvmdStreamProtocol.CreateAudioPcmFrame(48_000, 2, 123_456_789L, pcm);
        Assert.True(CvmdStreamProtocol.IsAudioFrame(frame.Flags));
        Assert.Equal(48_000, frame.Width);
        Assert.Equal(2, frame.Height);

        using var ms = new MemoryStream();
        await CvmdStreamProtocol.WriteFrameAsync(ms, frame, CancellationToken.None);
        ms.Position = 0;

        CvmdVideoFrame? decoded = await CvmdStreamProtocol.ReadFrameAsync(ms, CancellationToken.None);
        Assert.NotNull(decoded);
        Assert.True(CvmdStreamProtocol.IsAudioFrame(decoded.Value.Flags));
        Assert.Equal(48_000, decoded.Value.Width);
        Assert.Equal(2, decoded.Value.Height);
        Assert.Equal(123_456_789L, decoded.Value.CaptureMonoUs);
        Assert.Equal(pcm, decoded.Value.Payload);
    }

    [Fact]
    public void AudioDriftResampler_ClampsExtremeRatioAndProducesValidSamples()
    {
        var resampler = new AudioDriftResampler(channels: 2);
        short[] input = new short[960 * 2];
        for (int i = 0; i < input.Length; i++) input[i] = (short)((i % 200) * 100);
        short[] output = new short[1024 * 2];

        int count = resampler.Resample(input, ratio: 1.5, output);
        Assert.InRange(count, 900 * 2, 965 * 2);
    }

    [Fact]
    public void MediaSessionHub_ReleaseAllAndDeadmanTimeout_FireDeadmanReleased()
    {
        var hub = new Phase3MediaSessionHub();
        int[] releasedKeys = [];
        int[] releasedBtns = [];
        int fireCount = 0;
        hub.DeadmanReleased += (_, keys, btns) =>
        {
            fireCount++;
            releasedKeys = keys;
            releasedBtns = btns;
        };

        JsonElement keyDown = JsonSerializer.SerializeToElement(
            new InputEventPayload("key_down", Code: 0x41, Down: true),
            Phase3JsonContext.Default.InputEventPayload);
        JsonElement btnDown = JsonSerializer.SerializeToElement(
            new InputEventPayload("mouse_btn", Code: 0, Down: true),
            Phase3JsonContext.Default.InputEventPayload);
        JsonElement releaseAll = JsonSerializer.SerializeToElement(
            new InputEventPayload("release_all"),
            Phase3JsonContext.Default.InputEventPayload);

        hub.HandleIncomingInput("peer-1", keyDown, nowMonoMs: 1000);
        hub.HandleIncomingInput("peer-1", btnDown, nowMonoMs: 1010);
        bool triggered = hub.HandleIncomingInput("peer-1", releaseAll, nowMonoMs: 1020);

        Assert.True(triggered);
        Assert.Equal(1, fireCount);
        Assert.Contains(0x41, releasedKeys);
        Assert.Contains(0, releasedBtns);

        // Now press a key again and verify 800ms deadman timeout fires release
        hub.HandleIncomingInput("peer-1", keyDown, nowMonoMs: 2000);
        Assert.Equal(0, hub.TickDeadmanGuards(2500));
        Assert.Equal(1, hub.TickDeadmanGuards(2900));
        Assert.Equal(2, fireCount);
    }

    [Fact]
    public void ImeKeyMap_PassThroughAndLogicalKeyMappings_AreAccurate()
    {
        Assert.True(ImeKeyMap.IsImePassThroughVk(ImeKeyMap.VkShift));
        Assert.True(ImeKeyMap.IsImePassThroughVk(ImeKeyMap.VkLShift));
        Assert.True(ImeKeyMap.IsImePassThroughVk(ImeKeyMap.VkRShift));
        Assert.True(ImeKeyMap.IsImePassThroughVk(ImeKeyMap.VkLWin));
        Assert.True(ImeKeyMap.IsImePassThroughVk(ImeKeyMap.VkProcessKey));
        Assert.False(ImeKeyMap.IsImePassThroughVk('A'));
        Assert.False(ImeKeyMap.IsImePassThroughVk(0x0D));

        Assert.True(ImeKeyMap.TryMapLogicalKeyToVk("backspace", out int bs, out bool bsCtrl));
        Assert.Equal(0x08, bs);
        Assert.False(bsCtrl);

        Assert.True(ImeKeyMap.TryMapLogicalKeyToVk("enter", out int enter, out bool enterCtrl));
        Assert.Equal(0x0D, enter);
        Assert.False(enterCtrl);

        Assert.True(ImeKeyMap.TryMapLogicalKeyToVk("paste", out int paste, out bool pasteCtrl));
        Assert.Equal('V', paste);
        Assert.True(pasteCtrl);

        Assert.False(ImeKeyMap.TryMapLogicalKeyToVk("unknown_key", out _, out _));
    }

    [Fact]
    public void ImeCommitPayload_SourceGeneratedJson_PreservesUtf8ChineseText()
    {
        var orig = new ImeCommitPayload("cast", 42, "你好世界🚀");
        string json = JsonSerializer.Serialize(orig, Phase3JsonContext.Default.ImeCommitPayload);
        ImeCommitPayload? roundTrip = JsonSerializer.Deserialize(json, Phase3JsonContext.Default.ImeCommitPayload);
        Assert.NotNull(roundTrip);
        Assert.Equal("cast", roundTrip.CastSessionId);
        Assert.Equal(42, roundTrip.InputSeq);
        Assert.Equal("你好世界🚀", roundTrip.Text);
    }

    [Fact]
    public void InputEventCodec_UnifiesNormU16LegacyCoordsAndMouseButtons()
    {
        var normEvt = new InputEventPayload("mouse_abs", X: 0.5f, Y: 0.25f, CoordSpace: InputEventCodec.CoordSpaceNorm);
        var (u16x, u16y) = InputEventCodec.ResolveAbsoluteU16(normEvt);
        Assert.Equal(32768, u16x);
        Assert.Equal(16384, u16y);

        var u16Evt = new InputEventPayload("mouse_abs", X: 65535f, Y: 0f, CoordSpace: InputEventCodec.CoordSpaceU16);
        var (nx, ny) = InputEventCodec.ResolveAbsoluteNorm(u16Evt);
        Assert.Equal(1f, nx, precision: 5);
        Assert.Equal(0f, ny, precision: 5);

        // Legacy sender fallback: dx/dy carrying u16 with omitted coordSpace
        var legacyEvt = new InputEventPayload("mouse_abs", Dx: 32767.5f, Dy: 65535f);
        var (lnx, lny) = InputEventCodec.ResolveAbsoluteNorm(legacyEvt);
        Assert.InRange(lnx, 0.499f, 0.501f);
        Assert.Equal(1f, lny, precision: 5);

        // Unified mouse button codes: 1=Left, 2=Right, 3=Middle, default/0=Left
        Assert.Equal(InputEventCodec.MouseButtonLeft, InputEventCodec.NormalizeMouseButton(1));
        Assert.Equal(InputEventCodec.MouseButtonRight, InputEventCodec.NormalizeMouseButton(2));
        Assert.Equal(InputEventCodec.MouseButtonMiddle, InputEventCodec.NormalizeMouseButton(3));
        Assert.Equal(InputEventCodec.MouseButtonLeft, InputEventCodec.NormalizeMouseButton(0));

        // JSON round-trip with coordSpace preserved
        string json = JsonSerializer.Serialize(normEvt, Phase3JsonContext.Default.InputEventPayload);
        InputEventPayload? parsed = JsonSerializer.Deserialize(json, Phase3JsonContext.Default.InputEventPayload);
        Assert.NotNull(parsed);
        Assert.Equal("norm", parsed.CoordSpace);
        Assert.Equal(0.5f, parsed.X, precision: 5);
        Assert.Equal(0.25f, parsed.Y, precision: 5);
    }
}
